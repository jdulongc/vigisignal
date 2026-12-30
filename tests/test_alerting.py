"""Tests alerting (formatage Slack/Teams/Discord, déduplication stricte, flux RSS XML)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from app.alerting.dispatcher import (
    AlertDispatcher,
    format_discord_payload,
    format_slack_payload,
    format_teams_payload,
)
from app.alerting.rss import build_rss_feed
from app.config import Settings
from app.storage.database import Database
from app.storage.repositories import Repository


def _sig() -> dict:
    return {
        "signal_key": "CVE-2026-8888",
        "cve_id": "CVE-2026-8888",
        "title": "RCE pré-auth sur passerelle VPN",
        "summary": "Exploitation active détectée",
        "score": 82,
        "level": "Imminent",
        "is_pre_kev": True,
        "is_pre_certfr": True,
        "cvss_score": 9.8,
        "epss_score": 0.61,
        "epss_delta_7d": 0.24,
        "root_vendor": "OpenSSL Project",
        "root_product": "OpenSSL",
        "downstream_vendors": ["Fortinet"],
        "sources": ["zdi_published", "nuclei_templates"],
        "source_count": 2,
        "in_kev": False,
        "in_certfr": False,
        "has_nuclei": True,
        "has_active_exploitation": True,
        "score_breakdown": {"reasons": ["Template Nuclei disponible", "Accélération EPSS Δ7j (+24 pts)"]},
        "last_seen_at": "2026-12-30T10:00:00+00:00",
    }


def test_webhook_payload_formats():
    s = _sig()
    assert "blocks" in format_slack_payload(s)
    assert format_teams_payload(s)["attachments"][0]["content"]["type"] == "AdaptiveCard"
    assert format_discord_payload(s)["embeds"][0]["color"] == 0xE11D48


def test_alert_deduplication_in_sqlite(tmp_path: Path):
    db = Database(tmp_path / "alert.db")
    repo = Repository(db)
    s = _sig()
    repo.upsert_signals([s])
    settings = Settings(db_path=tmp_path / "alert.db")
    dispatcher = AlertDispatcher(settings, repo)

    extra = {"slack": "https://hooks.slack.example/test"}
    first = dispatcher.dispatch(min_score=70, dry_run=True, extra_targets=extra)
    assert first["sent"] == 1
    assert first["skipped_duplicate"] == 0

    second = dispatcher.dispatch(min_score=70, dry_run=True, extra_targets=extra)
    assert second["sent"] == 0
    assert second["skipped_duplicate"] == 1


def test_rss_feed_is_valid_xml():
    xml_text = build_rss_feed([_sig()], link="https://vigisignal.example/")
    root = ET.fromstring(xml_text)
    items = root.findall(".//item")
    assert len(items) == 1
    assert "CVE-2026-8888" in (items[0].findtext("link") or "")
    assert "CVE-2026-8888" in (items[0].findtext("guid") or "")
