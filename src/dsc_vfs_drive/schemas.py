"""Pydantic-схемы API DSC-VFS-Drive (клиентские сертификаты mTLS)."""

from __future__ import annotations

import datetime as dt

from pydantic import BaseModel, ConfigDict, Field


class ClientCertOut(BaseModel):
    """Клиентский сертификат для mTLS-входа в WebDAV (ответ владельцу)."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    fingerprint: str = ""
    label: str = ""
    revoked: bool = False
    issued_at: dt.datetime
    expires_at: dt.datetime


class ClientCertIssueRequest(BaseModel):
    """Запрос на выпуск клиентского сертификата."""

    label: str = Field(default="", max_length=128, description="Подпись/имя сертификата")


class ClientCertIssued(BaseModel):
    """Ответ о выпущенном сертификате (для перехода к скачиванию)."""

    id: int
    fingerprint: str = ""
    message: str = ""
