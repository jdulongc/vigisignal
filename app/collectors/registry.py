"""Chargement du catalogue déclaratif config/sources.yaml (métadonnées v3)."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml


def _infer_host(url: str) -> list[str]:
    try:
        host = (urlparse(url).hostname or "").lower()
        return [host] if host else []
    except Exception:
        return []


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
        src.setdefault("role", "relay")
        src.setdefault("org", str(src.get("source_id") or "unknown"))
        src.setdefault("reliability", float(src.get("weight", 1.0)))
        if not src.get("allowed_hosts"):
            hosts = _infer_host(str(src.get("url") or ""))
            for ex in (src.get("config") or {}).get("extra_urls") or []:
                for h in _infer_host(str(ex)):
                    if h not in hosts:
                        hosts.append(h)
            src["allowed_hosts"] = hosts
        # Garder une copie des métadonnées v3 dans config pour persistance transparente en SQLite
        cfg = dict(src.get("config") or {})
        cfg["_meta"] = {
            "org": src["org"],
            "role": src["role"],
            "reference_feed": src.get("reference_feed"),
            "allowed_hosts": list(src["allowed_hosts"]),
            "reliability": float(src["reliability"]),
        }
        src["config"] = cfg
        sources.append(src)
    return sources


def source_meta(source: dict[str, Any]) -> dict[str, Any]:
    """Extrait les métadonnées métier d'une source (qu'elle vienne du YAML ou de SQLite)."""
    cfg = source.get("config") or {}
    meta = cfg.get("_meta") or {}
    hosts = meta.get("allowed_hosts") or source.get("allowed_hosts") or _infer_host(str(source.get("url") or ""))
    return {
        "org": str(source.get("org") or meta.get("org") or source.get("source_id") or "unknown"),
        "role": str(source.get("role") or meta.get("role") or "relay"),
        "reference_feed": source.get("reference_feed") or meta.get("reference_feed"),
        "allowed_hosts": [str(h).lower() for h in hosts if h],
        "reliability": float(source.get("reliability") or meta.get("reliability") or source.get("weight") or 1.0),
    }


def build_source_meta_map(sources: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {str(s["source_id"]): source_meta(s) for s in sources}
