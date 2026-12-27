"""Dependency Injection: доступ к общим компонентам DSC-VFS-Drive.

Сервис разделяет с DSC-VFS-Web базу данных и каталог данных (config/data):
* настройки — `dsc_vfs_core.settings.AppSettings` (config/settings.json + env);
* БД — `dsc_vfs_core.db.Database` (PostgreSQL);
* ключи пользователей — key-ring-процесс (или локальный фолбэк).
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Annotated

from dsc_vfs_core import auth, crypto
from dsc_vfs_core.db import Database
from dsc_vfs_core.keyring import UserKeyError, UserKeyStore
from dsc_vfs_core.keyring_server import KeyRingClient
from dsc_vfs_core.log import get_logger
from dsc_vfs_core.models import Account, User
from dsc_vfs_core.settings import AppSettings
from dsc_vfs_core.storage.base import StorageDriver, StorageError
from dsc_vfs_core.storage.factory import build_driver
from dsc_vfs_core.storage.manager import DriverCache, StorageManager
from dsc_vfs_core.storage.worker import ChunkWorkerClient
from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

_bearer = HTTPBearer(auto_error=False)

log = get_logger(__name__)


def get_app_settings() -> AppSettings:
    return AppSettings.load()


SettingsDep = Annotated[AppSettings, Depends(get_app_settings)]


def get_db(settings: SettingsDep) -> Database:
    return app_state.db


def get_user_key_store(settings: SettingsDep) -> UserKeyStore:
    settings.ensure_rsa_keys()
    return UserKeyStore(
        private_key_pem=settings.rsa_private_pem,
        public_key_pem=settings.rsa_public_pem,
    )


class KeyRingService:
    """Фасад к хранилищу ключей пользователей.

    Единый интерфейс независимо от режима:
      * keyring_enabled=True → делегирует в изолированный key-ring-процесс (IPC);
      * keyring_enabled=False → локальный `UserKeyStore` + crypto (фолбэк/тесты).

    Безопасность: НИ ОДИН метод этого фасада не возвращает открытый user_key
    в основной процесс (кроме единственной санкционированной операции
    `raw_for_client_cert`, которая отдаёт ключ для немедленного встраивания
    в PKCS#12, уходящий клиенту).
    """

    def __init__(
        self,
        settings: AppSettings,
        client: KeyRingClient | None,
        store: UserKeyStore,
    ) -> None:
        self._settings = settings
        self._client = client
        self._store = store

    @property
    def enabled(self) -> bool:
        return self._client is not None and self._client.enabled

    def submit_wrapped(self, user_id: int, wrapped_b64: str) -> None:
        """Передать зашифрованный (RSA) user_key в хранилище."""
        if self.enabled and self._client is not None:
            self._client.receive_key(user_id, wrapped_b64)
            return
        self._store.receive(user_id, wrapped_b64)

    def unwrap_store(self, user_id: int, key_cipher: str, password: str) -> None:
        """Восстановить ключ из key_cipher паролем и сохранить (WebDAV Basic)."""
        if self.enabled and self._client is not None:
            self._client.unwrap_store(user_id, key_cipher, password)
            return
        user_key = crypto.unwrap_user_key(key_cipher, password)
        self._store.set(user_id, user_key)

    def set_from_master(self, user_id: int, key_cipher: str, master_key: str) -> None:
        """Восстановить ключ серверным master-key и сохранить (WebDAV mTLS)."""
        if self.enabled and self._client is not None:
            self._client.set_from_master(user_id, key_cipher, master_key)
            return
        user_key = crypto.decrypt_node_password(key_cipher, master_key)
        self._store.set(user_id, user_key)

    def has_key(self, user_id: int) -> bool:
        if self.enabled and self._client is not None:
            return self._client.has_key(user_id)
        return self._store.get(user_id) is not None

    def decrypt_account_password(self, user_id: int, account_id: int) -> str:
        if self.enabled and self._client is not None:
            return self._client.decrypt_account_password(user_id, account_id)
        user_key = self._store.get(user_id)
        if not user_key:
            raise UserKeyError("нет актуального ключа пользователя")
        account = app_state.db.repos.accounts.get(account_id, user_id) if app_state.db else None
        if account is None:
            raise UserKeyError(f"аккаунт не найден: {account_id}")
        if not account.password_cipher:
            return ""
        return crypto.decrypt_account_password(account.password_cipher, user_key)

    def decrypt_cipher(self, user_id: int, cipher_b64: str) -> str:
        if self.enabled and self._client is not None:
            return self._client.decrypt_cipher(user_id, cipher_b64)
        user_key = self._store.get(user_id)
        if not user_key:
            raise UserKeyError("нет актуального ключа пользователя")
        return crypto.decrypt_account_password(cipher_b64, user_key)

    def raw_for_client_cert(self, user_id: int) -> str:
        """ЕДИНСТВЕННОЕ исключение: отдать открытый ключ для встраивания в PKCS#12.

        Клиентский сертификат (mTLS) обязан содержать user_key владельца,
        поэтому ключ возвращается один раз для немедленного упаковывания
        в .p12-файл, уходящий клиенту. Нигде больше не используется.
        """
        if self.enabled and self._client is not None:
            return self._client.export_raw(user_id)
        user_key = self._store.get(user_id)
        if not user_key:
            raise UserKeyError("нет актуального ключа пользователя")
        return user_key


def _get_keyring_service() -> KeyRingService:
    """Вернуть общий фасад key-ring (создаёт локальный стора-фолбэк при первом обращении)."""
    if app_state.keyring_store is None:
        settings = app_state.settings or AppSettings()
        app_state.keyring_store = get_user_key_store(settings)
    return KeyRingService(
        settings=app_state.settings or AppSettings(),
        client=app_state.keyring_client,
        store=app_state.keyring_store,
    )


KeyRingServiceDep = Annotated[KeyRingService, Depends(_get_keyring_service)]


def _retry_params(settings: AppSettings) -> tuple[int, float]:
    sr = settings.storage_retries or {}
    return max(0, int(sr.get("attempts", 3))), max(0.0, float(sr.get("delay", 1.0)))


def _make_driver_factory(
    settings: AppSettings, user_id: int
) -> Callable[[Account], StorageDriver]:
    """Фабрика драйверов хранилища для конкретного пользователя.

    Создаёт драйвер нужного типа для аккаунта, расшифровывая его пароль
    через key-ring (user_key в основной процесс не попадает).
    """
    op_retries, retry_delay = _retry_params(settings)
    service = _get_keyring_service()

    def factory(account: Account) -> StorageDriver:
        password = ""
        if account.password_cipher:
            try:
                password = service.decrypt_cipher(user_id, account.password_cipher)
            except UserKeyError:
                raise StorageError(
                    "Отсутствует ключ пользователя для расшифровки пароля аккаунта"
                )
        return build_driver(
            account, password, settings.chunk_size, settings.storage_timeouts,
            op_retries=op_retries, retry_delay=retry_delay,
        )

    return factory


def build_storage_manager(
    settings: AppSettings, db: Database, user_id: int, service: KeyRingServiceDep = None
) -> StorageManager:
    """Построить StorageManager для пользователя без HTTP-контекста.

    Фабрика драйверов расшифровывает пароли аккаунтов через key-ring по
    `user_id` (открытый ключ в основной процесс не попадает). Менеджер и
    кэш драйверов разделены по пользователю (по user_id).
    """
    if service is None:
        service = _get_keyring_service()
    cache = app_state.driver_caches.get(user_id)
    op_retries, retry_delay = _retry_params(settings)
    factory = _make_driver_factory(settings, user_id)
    if cache is None:
        cache = DriverCache(factory)
        app_state.driver_caches[user_id] = cache
    return StorageManager(
        db=db,
        chunk_size=settings.chunk_size,
        driver_factory=factory,
        driver_cache=cache,
        master_key=settings.master_key,
        storage_timeouts=settings.storage_timeouts,
        op_retries=op_retries,
        retry_delay=retry_delay,
        chunk_worker=app_state.chunk_worker,
        account_password=(
            lambda account_id, uid: service.decrypt_account_password(uid, account_id)
        ) if service is not None else None,
    )


def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    db: Annotated[Database, Depends(get_db)],
) -> User:
    """Извлечь текущего пользователя из Bearer-токена."""
    token = credentials.credentials if credentials else None
    try:
        if not token:
            raise auth.AuthError("Не авторизован")
        user = db.repos.tokens.user_by_token_hash(auth.hash_token(token))
        if user is None:
            raise auth.AuthError("Недействительный токен")
        return user
    except auth.AuthError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


CurrentUser = Annotated[User, Depends(get_current_user)]


def get_current_user_key(
    current_user: CurrentUser,
    service: KeyRingServiceDep,
    x_vfs_key: Annotated[str | None, Header()] = None,
) -> KeyRingService:
    """Вернуть службу ключей, гарантируя наличие ключа пользователя.

    Заголовок `X-VFS-Key` содержит user_key, зашифрованный открытым
    ключом сервера (RSA-OAEP), — он уходит напрямую в key-ring. Если
    актуального ключа нет и заголовок не передан — ошибка 400.
    """
    if not service.has_key(current_user.id):
        if not x_vfs_key:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Требуется заголовок X-VFS-Key (ключ пользователя)",
            )
        try:
            service.submit_wrapped(current_user.id, x_vfs_key)
        except UserKeyError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc
    if not service.has_key(current_user.id):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Не удалось получить ключ пользователя",
        )
    return service


CurrentUserKey = Annotated[KeyRingService, Depends(get_current_user_key)]


class _AppState:
    def __init__(self) -> None:
        self.settings: AppSettings | None = None
        self.db: Database | None = None
        self.driver_caches: dict[int, DriverCache] = {}
        self.chunk_worker: ChunkWorkerClient | None = None
        self.keyring_client: KeyRingClient | None = None
        self.keyring_store: UserKeyStore | None = None


app_state = _AppState()


def _bootstrap_extension(settings: AppSettings) -> None:
    """Лениво загрузить внешнее расширение, если оно указано (хук http_open)."""
    name = (settings.extension or "").strip()
    if not name:
        return
    import importlib

    try:
        module = importlib.import_module(name)
    except ImportError:
        log.warning("Расширение %s не найдено — ядро работает без него", name)
        return
    register = getattr(module, "register", None)
    if callable(register):
        from dsc_vfs_core.hooks import hooks

        register(hooks, settings)
    else:
        log.warning("Расширение %s не предоставляет register(hooks, settings)", name)


def bootstrap(settings: AppSettings) -> None:
    """Инициализировать общее состояние приложения (вызывается при старте)."""
    settings.ensure_dirs()
    settings.ensure_rsa_keys()
    settings.ensure_master_key()
    settings.ensure_tls_certificate()
    app_state.settings = settings
    app_state.db = Database(settings.database_url())
    app_state.db.create_all()
    _bootstrap_extension(settings)
    worker = ChunkWorkerClient(settings)
    app_state.chunk_worker = worker
    worker.start()
    if settings.keyring_enabled:
        client = KeyRingClient(settings)
        app_state.keyring_client = client
        client.start()


def stop_workers() -> None:
    """Остановить фоновые worker-процессы (вызывается при завершении)."""
    worker = app_state.chunk_worker
    if worker is not None:
        worker.stop()
        app_state.chunk_worker = None
    keyring = app_state.keyring_client
    if keyring is not None:
        keyring.stop()
        app_state.keyring_client = None
