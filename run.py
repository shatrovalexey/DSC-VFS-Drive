#!/usr/bin/env python3
"""Запуск WebDAV-шлюза DSC-VFS-Drive.

    python run.py

Скрипт запускает FastAPI-приложение (по умолчанию https://127.0.0.1:8000/dav)
с самоподписанным TLS-сертификатом (генерируется при первом запуске).
Сервис использует те же настройки и БД, что и DSC-VFS-Web: перед запуском
убейтесь, что база и каталоги config/data доступны.
"""

from __future__ import annotations

import sys

import uvicorn

from dsc_vfs_core.settings import AppSettings
from dsc_vfs_drive.main import app


def main() -> int:
    settings = AppSettings.load()
    # Сервер всегда работает по HTTPS (самоподписанный сертификат).
    settings.ensure_tls_certificate()
    print(
        f"\nЗапуск WebDAV-шлюза: https://{settings.api_host}:{settings.api_port}/dav  "
        "(Ctrl+C для остановки)\n"
    )
    uvicorn.run(
        app,
        host=settings.api_host,
        port=settings.api_port,
        ssl_certfile=str(settings.tls_cert_path),
        ssl_keyfile=str(settings.tls_key_path),
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
