"""FastAPI-приложение DSC-VFS-Drive — WebDAV-шлюз для монтирования как диска."""

from __future__ import annotations

from contextlib import asynccontextmanager

from dsc_vfs_core.log import get_logger, setup_logging
from dsc_vfs_core.settings import AppSettings
from fastapi import FastAPI

from dsc_vfs_drive import __version__
from dsc_vfs_drive.cert_routes import router as cert_router
from dsc_vfs_drive.deps import app_state, bootstrap, stop_workers
from dsc_vfs_drive.webdav_routes import router as webdav_router

log = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = AppSettings.load()
    setup_logging(
        settings.log_level,
        log_file=settings.log_file,
        log_max_bytes=settings.log_max_bytes,
        log_backup_count=settings.log_backup_count,
    )
    bootstrap(settings)
    log.info("dsc-vfs-drive v%s запущен", __version__)
    try:
        yield
    finally:
        stop_workers()


app = FastAPI(
    title="dsc-vfs-drive API",
    description="WebDAV-шлюз децентрализованного хранилища: монтирование как сетевого диска",
    version=__version__,
    lifespan=lifespan,
)

app.include_router(cert_router)
app.include_router(webdav_router)


@app.get("/health", include_in_schema=False)
def health() -> dict:
    """Liveness-проверка."""
    return {"status": "ok", "db": app_state.db is not None}
