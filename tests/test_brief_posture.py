"""Tests de l'analyse approfondie de la posture des menaces (BriefService + exports Markdown/PDF)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.reporting.markdown_brief import render_brief_markdown
from app.reporting.pdf_exporter import _build_printable_html
from app.services.analytics_service import AnalyticsService
from app.services.brief_service import BriefService
from app.storage.database import Database
from app.storage.repositories import Repository


def test_brief_posture_analysis_and_recent_24h(tmp_path: Path) -> None:
    repo = Repository(Database(tmp_path / "brief.db"))
    now = datetime.now(timezone.utc)
    recent_ts = (now - timedelta(hours=3)).isoformat()
    old_ts = (now - timedelta(days=20)).isoformat()

    repo.upsert_signals(
        [
            {
                "signal_key": "CVE-2026-90001",
                "cve_id": "CVE-2026-90001",
                "title": "Pre-auth RCE on PHP runtime",
                "summary": "Critical flaw",
                "score": 62,
                "level": "Imminent",
                "emergence_score": 58,
                "intrinsic_score": 65,
                "is_pre_kev": True,
                "is_pre_nvd": False,
                "is_pre_certfr": True,
                "is_pre_cve": False,
                "in_kev": False,
                "in_certfr": False,
                "cvss_score": 9.8,
                "epss_score": 0.92,
                "epss_delta_7d": 0.24,
                "cwes": ["CWE-78"],
                "root_vendor": "PHP",
                "root_product": "PHP",
                "downstream_vendors": ["Cisco", "Fortinet", "Palo Alto Networks"],
                "sources": ["enisa_euvd", "cisco_psirt", "fortinet_psirt", "nuclei_templates"],
                "source_count": 4,
                "has_poc": True,
                "has_nuclei": True,
                "has_active_exploitation": True,
                "reactivated_legacy": False,
                "age_decay_applied": False,
                "score_breakdown": {"reasons": ["EPSS très élevé", "Propagation aval"]},
                "first_published_at": old_ts,
                "first_seen_at": old_ts,
                "last_seen_at": old_ts,
            },
            {
                "signal_key": "CVE-2026-90002",
                "cve_id": "CVE-2026-90002",
                "title": "Fresh detection from today",
                "summary": "Newly seen CVE",
                "score": 30,
                "level": "Surveillance",
                "emergence_score": 25,
                "intrinsic_score": 30,
                "is_pre_kev": True,
                "is_pre_nvd": False,
                "is_pre_certfr": True,
                "is_pre_cve": False,
                "in_kev": False,
                "in_certfr": False,
                "cvss_score": 7.5,
                "epss_score": 0.12,
                "epss_delta_7d": 0.02,
                "cwes": ["CWE-287"],
                "root_vendor": "OpenSSL Project",
                "root_product": "OpenSSL",
                "downstream_vendors": [],
                "sources": ["circl_sightings"],
                "source_count": 1,
                "has_poc": False,
                "has_nuclei": False,
                "has_active_exploitation": False,
                "reactivated_legacy": False,
                "age_decay_applied": False,
                "score_breakdown": {"reasons": ["Observation terrain"]},
                "first_published_at": recent_ts,
                "first_seen_at": recent_ts,
                "last_seen_at": recent_ts,
            },
        ]
    )

    brief = BriefService(repo, AnalyticsService(repo)).generate_brief()
    pa = brief["posture_analysis"]

    assert 0 <= pa["tension_index"] <= 100
    assert pa["tension_index"] > 0
    assert pa["trend"] in ("En hausse", "Active", "Stable")
    assert "CVE-2026-90001" in pa["executive_narrative"]
    assert len(pa["risk_drivers"]) == 4
    assert len(pa["recommendations"]) >= 2
    assert pa["activity_24h_count"] == 1
    assert [s["signal_key"] for s in brief["recent_24h"]] == ["CVE-2026-90002"]

    md = render_brief_markdown(brief)
    assert "Diagnostic de posture des menaces" in md
    assert "Plan d'action SOC recommandé" in md
    assert "Dernières détections (24 h / 72 h)" in md
    assert "[CVE-2026-90001](https://nvd.nist.gov/vuln/detail/CVE-2026-90001)" in md
    assert "https://nvd.nist.gov/vuln/detail/CVE-2026-90002" in md
    assert "https://www.cve.org/CVERecord?id=CVE-2026-90001" in md

    pdf_html = _build_printable_html(brief)
    assert 'href="https://nvd.nist.gov/vuln/detail/CVE-2026-90001"' in pdf_html
    assert 'href="https://nvd.nist.gov/vuln/detail/CVE-2026-90002"' in pdf_html
