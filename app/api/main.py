"""Point d'entrée FastAPI de VigiSignal v2."""

from __future__ import annotations

from fastapi import FastAPI

from app.api.routes import router
from app.collectors.registry import load_sources_yaml
from app.config import Settings, get_settings
from app.storage.database import Database
from app.storage.repositories import Repository


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or get_settings()
    db = Database(cfg.db_path)
    repo = Repository(db)
    if cfg.sources_yaml.exists():
        repo.sync_sources_from_yaml(load_sources_yaml(cfg.sources_yaml))

    app = FastAPI(
        title="VigiSignal v2",
        description="Veille des vulnérabilités et détection précoce des signaux faibles pré-KEV / pré-CERT-FR",
        version="2.0.0",
    )
    app.state.settings = cfg
    app.state.db = db
    app.state.repo = repo
    app.include_router(router)
    return app


app = create_app()
