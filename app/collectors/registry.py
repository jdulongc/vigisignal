"""Chargement du catalogue déclaratif config/sources.yaml."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


def load_sources_yaml(path: Path) -> list[dict[str, Any]]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    defaults = data.get("defaults", {}) or {}
    raw_sources = data.get("sources", []) or []
    sources: list[dict[str, Any]] = []
    for item in raw_sources:
        src = dict(defaults)
        src.update(item)
        src.setdefault("enabled", True)
        src.setdefault("config", {})
        sources.append(src)
    return sources
