"""Tests des exports v3 (Markdown & PDF HTML) avec liens CVE cliquables et bandeaux dégradés."""

from __future__ import annotations

from app.reporting.markdown_brief import render_brief_markdown
from app.reporting.pdf_exporter import _build_printable_html


def test_v3_markdown_and_pdf_exports_have_cve_links_and_banners() -> None:
    signals = [
        {
            "signal_key": "CVE-2026-90001",
            "cve_id": "CVE-2026-90001",
            "title": "Pre-auth RCE on PHP runtime",
            "title_plain": "PHP — RCE pré-auth",
            "lane": "early_signal",
            "exploitation": {"level": "likely", "why": "Accélération EPSS +24 pts"},
            "impact": {"level": "critical", "why": "RCE, CVSS 9.8"},
            "confidence": {"level": "high", "primary_sources": 2},
            "status_refs": {
                "kev": {"state": "no", "date": None},
                "epss": {"value": 0.92, "delta_7d": 0.24, "as_of": "2027-01-01"},
            },
            "product": {"vendor": "PHP", "name": "PHP"},
            "changes_since_last_run": [{"type": "epss_jump", "label": "EPSS 68%→92%"}],
        },
        {
            "signal_key": "CVE-2026-90002",
            "cve_id": "CVE-2026-90002",
            "title": "Exploited VPN flaw",
            "title_plain": "FortiOS — Exploitation confirmée",
            "lane": "confirmed_exploited",
            "exploitation": {"level": "confirmed", "why": "Catalogue CISA KEV"},
            "impact": {"level": "critical", "why": "RCE, CVSS 9.8"},
            "confidence": {"level": "high", "primary_sources": 3},
            "status_refs": {
                "kev": {"state": "yes", "date": "2026-12-30"},
                "epss": {"value": 0.85, "delta_7d": 0.12, "as_of": "2027-01-01"},
            },
            "product": {"vendor": "Fortinet", "name": "FortiOS"},
            "changes_since_last_run": [],
        },
    ]
    health = {
        "generated_at": "2027-01-01T12:00:00+00:00",
        "rules_version": "2027.01.1",
        "kev_catalog_size": 1480,
        "latest_epss_date": "2027-01-01",
        "sources_summary": {"ok": 35, "enabled": 35, "degraded": 0, "rate_limited": 0, "error": 0},
        "last_run": {"run_id": "run-test"},
        "banners": [{"feed": "nvd", "severity": "warning", "message": "NVD en retard (> 24 h)"}],
    }

    md = render_brief_markdown(signals, health)
    assert "Signal précoce" in md
    assert "Confirmé exploité" in md
    assert "NVD en retard (> 24 h)" in md
    assert "https://nvd.nist.gov/vuln/detail/CVE-2026-90001" in md
    assert "https://www.cve.org/CVERecord?id=CVE-2026-90001" in md
    assert "https://nvd.nist.gov/vuln/detail/CVE-2026-90002" in md

    pdf_html = _build_printable_html(signals, health)
    assert 'href="https://nvd.nist.gov/vuln/detail/CVE-2026-90001"' in pdf_html
    assert 'href="https://nvd.nist.gov/vuln/detail/CVE-2026-90002"' in pdf_html
    assert "NVD en retard" in pdf_html
