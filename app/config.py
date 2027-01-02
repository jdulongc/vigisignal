"""Configuration centralisée de VigiSignal v3."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


@dataclass
class Settings:
    """Paramètres globaux résolus exclusivement depuis les variables d'environnement."""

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
            "VigiSignal/3.0 (+https://github.com/jdulongc/vigisignal; veille-vuln)",
        )
    )
    api_token: str | None = field(default_factory=lambda: os.environ.get("VIGISIGNAL_API_TOKEN") or None)
    nvd_api_key: str | None = field(default_factory=lambda: os.environ.get("NVD_API_KEY") or None)
    github_token: str | None = field(default_factory=lambda: os.environ.get("GITHUB_TOKEN") or None)

    # EPSS CSV quotidien complet
    epss_bulk_url: str = field(
        default_factory=lambda: os.environ.get(
            "VIGISIGNAL_EPSS_BULK_URL",
            "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
        )
    )
    epss_history_base_url: str = field(
        default_factory=lambda: os.environ.get(
            "VIGISIGNAL_EPSS_HISTORY_BASE_URL",
            "https://epss.empiricalsecurity.com",
        )
    )

    # LLM OpenRouter (crédits actifs par défaut : anthropic/claude-haiku-5.5), strictement isolé du scoring
    llm_disabled: bool = field(
        default_factory=lambda: os.environ.get("VIGISIGNAL_LLM_DISABLED", "").lower() in ("1", "true", "yes")
    )
    openrouter_api_key: str | None = field(default_factory=lambda: os.environ.get("OPENROUTER_API_KEY") or None)
    openrouter_model: str = field(
        default_factory=lambda: os.environ.get("OPENROUTER_MODEL") or "anthropic/claude-haiku-5.5"
    )
    gemini_api_key: str | None = field(default_factory=lambda: os.environ.get("GEMINI_API_KEY") or None)
    groq_api_key: str | None = field(default_factory=lambda: os.environ.get("GROQ_API_KEY") or None)
    enable_gh_models: bool = field(
        default_factory=lambda: os.environ.get("VIGISIGNAL_ENABLE_GH_MODELS", "").lower() in ("1", "true", "yes")
    )
    llm_max_signals: int = field(
        default_factory=lambda: int(os.environ.get("VIGISIGNAL_LLM_MAX_SIGNALS", "60"))
    )
    llm_max_calls_per_day: int = field(
        default_factory=lambda: int(os.environ.get("VIGISIGNAL_LLM_MAX_PER_DAY", "250"))
    )
    llm_max_daily_cost_usd: float = field(
        default_factory=lambda: float(os.environ.get("VIGISIGNAL_LLM_MAX_DAILY_USD", "0.50"))
    )
    llm_monthly_budget_usd: float = field(
        default_factory=lambda: float(os.environ.get("VIGISIGNAL_LLM_MONTHLY_BUDGET_USD", "2.00"))
    )
    llm_max_new_per_run: int = field(
        default_factory=lambda: int(os.environ.get("VIGISIGNAL_LLM_MAX_NEW_PER_RUN", "20"))
    )
    llm_max_diffs_per_run: int = field(
        default_factory=lambda: int(os.environ.get("VIGISIGNAL_LLM_MAX_DIFFS_PER_RUN", "8"))
    )
    llm_max_extractions_per_run: int = field(
        default_factory=lambda: int(os.environ.get("VIGISIGNAL_LLM_MAX_EXTRACTIONS_PER_RUN", "10"))
    )
    llm_max_contradictions_per_run: int = field(
        default_factory=lambda: int(os.environ.get("VIGISIGNAL_LLM_MAX_CONTRADICTIONS_PER_RUN", "8"))
    )
    llm_max_soc_playbooks_per_run: int = field(
        default_factory=lambda: int(os.environ.get("VIGISIGNAL_LLM_MAX_SOC_PLAYBOOKS_PER_RUN", "10"))
    )
    llm_min_interval_seconds: float = field(
        default_factory=lambda: float(os.environ.get("VIGISIGNAL_LLM_INTERVAL_SEC", "0.25"))
    )

    # Concurrence & résilience
    global_concurrency: int = 16
    default_domain_concurrency: int = 4
    default_timeout: float = 15.0
    max_retries: int = 3
    retry_sleep_cap_seconds: float = 12.0
    circuit_breaker_threshold: int = 3
    circuit_breaker_cooldown_seconds: int = 900
    snapshot_retention_days: int = 120
    active_window_days: int = 45
    enrich_max_cves: int = 80
    certfr_enrich_top: int = 15
    nvd_max_pages: int = 3
    reference_stale_hours: int = 24
    collect_cooldown_seconds: int = 60

    chrome_bin: str = field(
        default_factory=lambda: os.environ.get("CHROME_BIN", "/usr/bin/google-chrome")
    )
    slack_webhook: str | None = field(default_factory=lambda: os.environ.get("VIGISIGNAL_SLACK_WEBHOOK") or None)
    teams_webhook: str | None = field(default_factory=lambda: os.environ.get("VIGISIGNAL_TEAMS_WEBHOOK") or None)
    discord_webhook: str | None = field(default_factory=lambda: os.environ.get("VIGISIGNAL_DISCORD_WEBHOOK") or None)
    generic_webhook: str | None = field(default_factory=lambda: os.environ.get("VIGISIGNAL_GENERIC_WEBHOOK") or None)
    base_url: str = field(default_factory=lambda: os.environ.get("VIGISIGNAL_BASE_URL", ""))


def get_settings() -> Settings:
    """Retourne une instance de configuration fraîche."""
    return Settings()
