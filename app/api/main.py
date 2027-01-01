"""Point d'entrée FastAPI durci de VigiSignal v3 (CSP stricte & en-têtes de sécurité)."""

from __future__ import annotations

from fastapi import FastAPI, Request

from app.api.routes import router
from app.collectors.registry import load_sources_yaml
from app.config import Settings, get_settings
from app.storage.database import Database
from app.storage.v3_repository import V3Repository

_CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'; "
    "object-src 'none'"
)


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or get_settings()
    db = Database(cfg.db_path)
    repo = V3Repository(db)
    if cfg.sources_yaml.exists():
        repo.sync_sources_from_yaml(load_sources_yaml(cfg.sources_yaml))

    app = FastAPI(
        title="VigiSignal v3",
        description="Veille globale des signaux faibles (2 dimensions, 3 files, observations append-only)",
        version="3.0.0",
    )
    app.state.settings = cfg
    app.state.db = db
    app.state.repo = repo
    app.state.collect_lock_until = 0.0

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("Content-Security-Policy", _CSP_HEADER)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    app.include_router(router)
    return app


app = create_app()
