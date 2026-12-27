# DSC-VFS-Drive

WebDAV-шлюз для монтирования **децентрализованного невидимого хранилища**
(проект DSC-VFS) как сетевого диска в Windows, Linux и macOS.

## Основное назначение

Файл делится на части; каждая часть шифруется своим ключом и размещается на произвольном аккаунте; при скачивании части качаются параллельно и собираются по порядку.

## Что это

Отдельный сервис (FastAPI) поверх ядра [`dsc-vfs-core`](https://github.com/shatrovalexey/DSC-VFS-Core),
вынесенный из проекта [DSC-VFS-Web](https://github.com/shatrovalexey/DSC-VFS-Web).
Он открывает WebDAV-шлюз на адресе `https://<сервер>:<порт>/dav` и работает
с той же базой данных и тем же каталогом `config/` и `data/`, что и веб-сервер.

Возможности:

* **WebDAV-шлюз** — `PROPFIND`, `GET`/`HEAD`, `PUT`, `MKCOL`, `DELETE`,
  `MOVE`, `COPY`, `OPTIONS`, минимальные `LOCK`/`UNLOCK` (для `davfs2` и др.).
* **Авторизация по паролю** — HTTP Basic (e-mail и пароль пользователя),
  независимо от веб-сессии; ключ пользователя восстанавливается из БД.
* **Авторизация по клиентскому сертификату (mTLS)** — вместо пароля:
  выпуск/список/скачивание/отзыв `.p12` через `/api/webdav/client-cert*`.
* **HTTPS** с самоподписанным сертификатом (генерируется при первом запуске);
  пример конфигурации nginx с mTLS — [`docker/nginx-mtls.conf`](docker/nginx-mtls.conf).

## Установка и запуск

Сервис использует настройки из `config/settings.json` (и переменные окружения
`DB_*`, `API_HOST`, `API_PORT`, `KEYRING_ENABLED`, …) — те же, что у
DSC-VFS-Web. Запускайте его с доступом к тому же каталогу `config/` и `data/`
и той же базе PostgreSQL.

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e .
python run.py                  # https://<API_HOST>:<API_PORT>/dav
```

Если DSC-VFS-Web уже занимает порт `8000`, задайте Drive другой порт,
например: `API_PORT=8001 python run.py`.

### Endpoints

| Метод | Путь | Описание |
| --- | --- | --- |
| WebDAV | `/dav/...` | Шлюз для монтирования (Basic или mTLS) |
| GET | `/api/webdav/certificate/status` | Адрес шлюза WebDAV |
| POST | `/api/webdav/client-cert` | Выпустить клиентский сертификат (mTLS) |
| GET | `/api/webdav/client-certs` | Список своих клиентских сертификатов |
| GET | `/api/webdav/client-cert/{id}/download` | Скачать `.p12` |
| DELETE | `/api/webdav/client-cert/{id}` | Отозвать сертификат |
| GET | `/health` | Liveness-проверка |

API-маршруты требуют `Authorization: Bearer <токен>` (токен веб-сессии
DSC-VFS-Web); для выпуска сертификата нужен ключ пользователя — заголовок
`X-VFS-Key`.

## Монтирование как диска

Инструкции для Windows (Проводник), Linux (`davfs2`) и macOS (Finder),
настройка доверия самоподписанному сертификату и вход по mTLS —
в [`docs/webdav-mounting.md`](docs/webdav-mounting.md).

## Разработка

```bash
make test     # pytest
make lint     # ruff
```

## Лицензия

**Freeware**: бесплатное использование в личных некоммерческих целях;
коммерческое — по отдельному договору с правообладателем.

Правообладатель — Шатров Алексей Сергеевич <mail@ashatrov.ru>.
Текст лицензии — в [LICENSE](LICENSE) (Markdown/текст) и
[LICENSE.pdf](LICENSE.pdf).
