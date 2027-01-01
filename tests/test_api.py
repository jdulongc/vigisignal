"""Tests de contrat API FastAPI v3, en-têtes de sécurité, auth des mutations et FTS5 XSS-safe."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.api.main import create_app
from app.config import Settings


def _sig_v3(key: str, lane: str = "early_signal", title: str = "Test RCE") -> dict:
    return {
        "signal_key": key,
        "cve_id": key,
        "title": title,
        "title_plain": title,
        "summary": "Critical flaw",
        "lane": lane,
        "priority_rank": 190,
        "exploitation": {"level": "likely", "why": "EPSS +18 pts", "evidence_ids": []},
        "impact": {"level": "critical", "why": "RCE, CVSS 9.8"},
        "confidence": {"level": "high", "primary_sources": 2, "contradictions": []},
        "status_refs": {
            "kev": {"state": "no", "date": None},
            "certfr": {"state": "no", "url": None},
            "nvd": {"state": "present"},
            "epss": {"value": 0.45, "percentile": 0.96, "delta_7d": 0.18, "delta_30d": 0.30, "as_of": "2027-01-01", "state": "ok", "series": []},
            "patch": {"state": "unknown", "version": None},
        },
        "product": {"vendor": "OpenSSL Project", "name": "OpenSSL", "cpe": None, "purl": "pkg:generic/openssl", "attribution_source": "osv_purl", "downstream_vendors": ["Fortinet"]},
        "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/PR:N/UI:N",
        "cwes": ["CWE-787"],
        "sources": ["osv_dev", "fortinet_psirt"],
        "source_count": 2,
        "changes_since_last_run": [{"type": "new", "label": "Nouveau signal"}],
        "observation_window": {"from": "2026-12-30", "to": "2027-01-01"},
        "suggested_action": "verify_exposure",
        "watchlist_match": False,
        "ai_summary": None,
        "provenance": {"rules_version": "2027.01.1", "run_id": "run-1", "computed_at": "2027-01-01T12:00:00+00:00"},
        "first_published_at": "2026-12-30T00:00:00+00:00",
        "first_seen_at": "2026-12-30T00:00:00+00:00",
        "last_seen_at": "2027-01-01T12:00:00+00:00",
        "_has_verified_poc": True,
    }


def test_api_v3_contracts_security_headers_and_auth(tmp_path: Path) -> None:
    cfg = Settings(
        db_path=tmp_path / "api_v3.db",
        sources_yaml=Path(__file__).resolve().parent.parent / "config" / "sources.yaml",
        api_token="secret-token-123",
    )
    app = create_app(cfg)
    app.state.repo.replace_active_signals_v3(
        [_sig_v3("CVE-2026-9999", title="XSS probe <img src=x onerror=alert(1)> OpenSSL")],
        "run-1",
        "2027-01-01T12:00:00+00:00",
    )
    client = TestClient(app)

    r_home = client.get("/")
    assert r_home.status_code == 200
    assert "Content-Security-Policy" in r_home.headers
    assert r_home.headers["X-Content-Type-Options"] == "nosniff"
    assert r_home.headers["X-Frame-Options"] == "DENY"

    assert client.get("/api/health").json()["version"] == "3.0.0"

    q = client.get("/api/v3/queue", params={"lane": "early_signal", "q": "CVE-2026-9999"})
    assert q.status_code == 200
    data = q.json()
    assert data["counts"]["early_signal"] == 1
    assert "<img" not in data["signals"][0]["search_snippet"]
    assert "&lt;img src=x onerror=alert(1)&gt;" in data["signals"][0]["search_snippet"]
    q2 = client.get("/api/v3/queue", params={"lane": "early_signal", "q": "OpenSSL"})
    assert "<mark>OpenSSL</mark>" in q2.json()["signals"][0]["search_snippet"]

    assert client.get("/api/v3/signals/CVE-2026-9999").status_code == 200
    assert client.get("/api/v3/health").status_code == 200
    assert client.get("/api/v3/trends").status_code == 200
    assert "https://nvd.nist.gov/vuln/detail/CVE-2026-9999" in client.get("/api/v3/brief.md").text
    assert client.get("/api/v3/feed/early.xml").status_code == 200

    # Export public sans watchlist
    exp = client.get("/api/v3/export.json").json()
    assert "watchlist" not in exp

    # SSRF : POST /api/sources supprimé
    assert client.post("/api/sources", json={"source_id": "evil", "name": "Evil", "url": "http://169.254.169.254"}).status_code == 404

    # Auth requise sur les mutations quand VIGISIGNAL_API_TOKEN est défini
    assert client.post("/api/v3/triage/CVE-2026-9999", json={"state": "relevant"}).status_code == 401
    ok = client.post(
        "/api/v3/triage/CVE-2026-9999",
        json={"state": "relevant", "note": "Validé"},
        headers={"X-VigiSignal-Token": "secret-token-123"},
    )
    assert ok.status_code == 200
    assert ok.json()["state"] == "relevant"
