"""Tests alerting v3 : transitions d'état uniquement, zéro spam score//5, RSS XML v3."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from app.alerting.dispatcher import (
    AlertDispatcher,
    detect_alert_transition,
    format_discord_payload,
    format_slack_payload,
    format_teams_payload,
)
from app.alerting.rss import build_rss_feed
from app.config import Settings
from app.storage.database import Database
from app.storage.v3_repository import V3Repository


def _sig_v3(changes: list[dict] | None = None, lane: str = "early_signal", is_active: bool = True) -> dict:
    return {
        "signal_key": "CVE-2026-8888",
        "cve_id": "CVE-2026-8888",
        "title": "RCE pré-auth sur passerelle VPN",
        "title_plain": "FortiOS — RCE pré-auth SSL-VPN",
        "summary": "Accélération EPSS détectée",
        "lane": lane,
        "priority_rank": 210,
        "exploitation": {"level": "likely", "why": "Accélération EPSS +24 pts", "evidence_ids": []},
        "impact": {"level": "critical", "why": "RCE, CVSS 9.8"},
        "confidence": {"level": "high", "primary_sources": 2, "contradictions": []},
        "status_refs": {
            "kev": {"state": "no", "date": None},
            "certfr": {"state": "no", "url": None},
            "nvd": {"state": "present"},
            "epss": {"value": 0.61, "percentile": 0.98, "delta_7d": 0.24, "delta_30d": 0.40, "as_of": "2027-01-01", "state": "ok", "series": []},
            "patch": {"state": "unknown", "version": None},
        },
        "product": {"vendor": "Fortinet", "name": "FortiOS", "cpe": None, "purl": None, "attribution_source": "dictionary", "downstream_vendors": []},
        "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/PR:N/UI:N",
        "cwes": ["CWE-787"],
        "sources": ["fortinet_psirt", "nuclei_templates"],
        "source_count": 2,
        "changes_since_last_run": changes if changes is not None else [{"type": "new", "label": "Nouveau signal"}],
        "observation_window": {"from": "2026-12-28", "to": "2027-01-01"},
        "suggested_action": "verify_exposure",
        "watchlist_match": False,
        "ai_summary": None,
        "provenance": {"rules_version": "2027.01.1", "run_id": "run-1", "computed_at": "2027-01-01T12:00:00+00:00"},
        "first_published_at": "2026-12-28T00:00:00+00:00",
        "first_seen_at": "2026-12-28T00:00:00+00:00",
        "last_seen_at": "2027-01-01T12:00:00+00:00",
        "is_active": is_active,
        "_has_verified_poc": True,
    }


def test_transition_detection_ignores_unchanged_and_zombies():
    assert detect_alert_transition(_sig_v3(changes=[])) is None
    assert detect_alert_transition(_sig_v3(is_active=False)) is None
    sig_noise = _sig_v3()
    sig_noise["triage"] = {"state": "noise"}
    assert detect_alert_transition(sig_noise) is None
    tr = detect_alert_transition(_sig_v3(changes=[{"type": "kev_added", "label": "KEV"}]))
    assert tr is not None and tr[0] == "kev_added"


def test_webhook_payload_formats():
    s = _sig_v3()
    assert "blocks" in format_slack_payload(s, "new_early_signal")
    assert format_teams_payload(s, "new_early_signal")["attachments"][0]["content"]["type"] == "AdaptiveCard"
    assert format_discord_payload(s, "kev_added")["embeds"][0]["color"] == 0xF59E0B


def test_alert_deduplication_in_sqlite(tmp_path: Path):
    db = Database(tmp_path / "alert.db")
    repo = V3Repository(db)
    repo.replace_active_signals_v3([_sig_v3()], "run-1", "2027-01-01T12:00:00+00:00")
    dispatcher = AlertDispatcher(Settings(db_path=tmp_path / "alert.db"), repo)

    extra = {"slack": "https://hooks.slack.example/test"}
    first = dispatcher.dispatch(dry_run=True, channels_override=extra)
    assert first["sent"] == 1
    assert first["skipped_duplicate"] == 0

    second = dispatcher.dispatch(dry_run=True, channels_override=extra)
    assert second["sent"] == 0
    assert second["skipped_duplicate"] == 1


def test_rss_feed_is_valid_xml():
    xml_text = build_rss_feed([_sig_v3()], link="https://jdulongc.github.io/vigisignal/")
    root = ET.fromstring(xml_text)
    items = root.findall(".//item")
    assert len(items) == 1
    assert "CVE-2026-8888" in (items[0].findtext("link") or "")
    assert "CVE-2026-8888" in (items[0].findtext("guid") or "")
