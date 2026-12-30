"""Configuration centralisée de VigiSignal v2."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


@dataclass
class Settings:
    """Paramètres globaux résolus depuis les variables d'environnement."""

    base_dir: Path = BASE_DIR
    db_path: Path = field(
        default_factory=lambda: Path(os.environ.get("VIGISIGNAL_DB_PATH", str(BASE_DIR / "data" / "vigisignal.db")))
    )
    sources_yaml: Path = field(
        default_factory=lambda: Path(os.environ.get("VIGISIGNAL_SOURCES_YAML", str(BASE_DIR / "config" / "sources.yaml")))
    )
    dist_dir: Path = field(
        default_factory=lambda: Path(os.environ.get("VIGISIGNAL_DIST_DIR", str(BASE_DIR / "dist")))
    )
    user_agent: str = field(
        default_factory=lambda: os.environ.get(
            "VIGISIGNAL_USER_AGENT",
            "VigiSignal/2.0 (+https://github.com/vigisignal/vigisignal; veille-vuln)",
        )
    )
    nvd_api_key: str | None = field(default_factory=lambda: os.environ.get("NVD_API_KEY") or None)
    github_token: str | None = field(default_factory=lambda: os.environ.get("GITHUB_TOKEN") or None)
    global_concurrency: int = 16
    default_domain_concurrency: int = 4
    default_timeout: float = 15.0
    max_retries: int = 3
    circuit_breaker_threshold: int = 3
    circuit_breaker_cooldown_seconds: int = 900
    snapshot_retention_days: int = 90
    enrich_max_cves: int = 45
    certfr_enrich_top: int = 12
    chrome_bin: str = field(
        default_factory=lambda: os.environ.get("CHROME_BIN", "/usr/bin/google-chrome")
    )
    slack_webhook: str | None = field(default_factory=lambda: os.environ.get("VIGISIGNAL_SLACK_WEBHOOK") or None)
    teams_webhook: str | None = field(default_factory=lambda: os.environ.get("VIGISIGNAL_TEAMS_WEBHOOK") or None)
    discord_webhook: str | None = field(default_factory=lambda: os.environ.get("VIGISIGNAL_DISCORD_WEBHOOK") or None)
    generic_webhook: str | None = field(default_factory=lambda: os.environ.get("VIGISIGNAL_GENERIC_WEBHOOK") or None)
    alert_cooldown_hours: int = 24
    base_url: str = field(default_factory=lambda: os.environ.get("VIGISIGNAL_BASE_URL", ""))


def get_settings() -> Settings:
    """Retourne une instance de configuration fraîche."""
    return Settings()
