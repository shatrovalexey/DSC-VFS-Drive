"""Общие фикстуры для автотестов DSC-VFS-Drive (pytest + httpx TestClient).

Используется та же локальная тестовая PostgreSQL-база, что и у DSC-VFS-Web
(задаётся через `config/settings.json`, переменные окружения `DB_*` или
pytest опции). Между тестами таблицы очищаются, чтобы тесты были изолированы.
"""

from __future__ import annotations

import base64
import uuid

import pytest
from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import RSA
from dsc_vfs_core import auth, crypto
from dsc_vfs_core.db import Database
from dsc_vfs_core.settings import AppSettings
from fastapi.testclient import TestClient

from dsc_vfs_drive import deps
from dsc_vfs_drive.main import app

PASSWORD = "secret-pass-123"


@pytest.fixture(scope="session")
def settings() -> AppSettings:
    """Настройки приложения из config/settings.json (или env DB_*)."""
    return AppSettings.load()


@pytest.fixture(scope="session", autouse=True)
def db(settings: AppSettings) -> Database:
    """Подключение к тестовой базе (пересоздаёт схему с нуля)."""
    database = Database(settings.database_url())
    database.drop_all()
    database.create_all()
    return database


@pytest.fixture()
def client(settings: AppSettings):
    """HTTP-клиент приложения (lifespan выполняется)."""
    with TestClient(app) as c:
        yield c


@pytest.fixture()
def email() -> str:
    """Уникальный e-mail на каждый тест (изоляция от остатков в БД)."""
    return f"user-{uuid.uuid4().hex[:12]}@example.com"


def _encrypt_user_key(public_key_pem: str, user_key: str) -> str:
    """Зашифровать user_key открытым RSA-ключом сервера (RSA-OAEP)."""
    pub = RSA.import_key(public_key_pem)
    cipher = PKCS1_OAEP.new(pub)
    return base64.b64encode(cipher.encrypt(user_key.encode("utf-8"))).decode("ascii")


@pytest.fixture()
def user(client, email):
    """Создан подтверждённый пользователь (напрямую в БД, без веб-регистрации)."""
    db = deps.app_state.db
    user_key = "k" + uuid.uuid4().hex * 2
    created = db.repos.users.create(
        email,
        crypto.hash_password(PASSWORD),
        key_cipher=crypto.wrap_user_key(user_key, PASSWORD),
        is_admin=False,
        email_confirmed=True,
    )
    token = auth.generate_token()
    db.repos.tokens.create(created.id, auth.hash_token(token), ttl=3600)
    return {
        "token": token,
        "user_key": user_key,
        "email": email,
        "user_id": created.id,
        "password": PASSWORD,
    }


@pytest.fixture()
def user_headers(client, user) -> dict:
    """Заголовки авторизации + X-VFS-Key (зашифрованный ключ пользователя)."""
    settings = deps.app_state.settings
    settings.ensure_rsa_keys()
    wrapped = _encrypt_user_key(settings.rsa_public_pem, user["user_key"])
    return {
        "Authorization": f"Bearer {user['token']}",
        "X-VFS-Key": wrapped,
    }
