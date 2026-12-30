"""Tests de contrat de l'API FastAPI VigiSignal v2."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.api.main import create_app
from app.config import Settings


def test_api_contracts(tmp_path: Path):
    cfg = Settings(db_path=tmp_path / "api.db", dist_dir=tmp_path / "dist")
    app = create_app(cfg)
    repo = app.state.repo
    repo.upsert_signals(
        [
            {
                "signal_key": "CVE-2026-7001",
                "cve_id": "CVE-2026-7001",
                "title": "Critical OpenSSL pre-auth flaw",
                "summary": "Remote code execution via TLS handshake",
                "score": 76,
                "level": "Imminent",
                "emergence_score": 52,
                "intrinsic_score": 24,
                "is_pre_kev": True,
                "is_pre_nvd": True,
                "is_pre_certfr": True,
                "is_pre_cve": False,
                "in_kev": False,
                "in_certfr": False,
                "nvd_status": "Received",
                "cvss_score": 9.8,
                "epss_score": 0.42,
                "epss_percentile": 0.98,
                "epss_delta_7d": 0.16,
                "epss_delta_30d": 0.30,
                "epss_series": [{"date": "2026-12-23", "epss": 0.26}, {"date": "2026-12-30", "epss": 0.42}],
                "ssvc": {"exploitation": "poc", "automatable": "yes", "technical_impact": "total"},
                "cwes": ["CWE-787"],
                "root_vendor": "OpenSSL Project",
                "root_product": "OpenSSL",
                "root_cpe": "cpe:2.3:a:openssl:openssl:3.2:*:*:*:*:*:*:*",
                "root_purl": "pkg:generic/openssl",
                "attribution_source": "osv_purl",
                "downstream_vendors": ["Fortinet"],
                "downstream_entries": [{"vendor": "Fortinet", "source_id": "fortinet_psirt", "url": "https://f.example"}],
                "sources": ["fortinet_psirt", "enisa_euvd", "nuclei_templates"],
                "source_count": 3,
                "has_poc": True,
                "has_nuclei": True,
                "has_active_exploitation": False,
                "age_days": 2,
                "age_decay_applied": False,
                "reactivated_legacy": False,
                "watchlist_match": False,
                "score_breakdown": {"epss": 20, "lead_time": 11, "pre_cve": 0, "convergence": 14, "weaponization": 17, "surface_cwe": 14, "reasons": ["Accélération EPSS"]},
                "first_published_at": "2026-12-28T10:00:00+00:00",
                "first_seen_at": "2026-12-28T11:00:00+00:00",
                "last_seen_at": "2026-12-30T10:00:00+00:00",
            }
        ]
    )
    client = TestClient(app)

    assert client.get("/").status_code == 200
    assert client.get("/api/health").json()["version"] == "2.0.0"
    assert client.get("/api/overview").json()["total_signals"] == 1
    assert client.get("/api/brief").json()["posture"] in ("Modérée", "Élevée", "Critique", "Sous contrôle")
    assert "VigiSignal v2" in client.get("/api/brief.md").text
    assert client.get("/api/analytics?mode=root").status_code == 200
    assert client.get("/api/analytics?mode=downstream").status_code == 200
    assert client.get("/api/deltas").status_code == 200
    assert client.get("/api/lead-times").status_code == 200
    assert client.get("/api/signals").json()["count"] == 1
    assert client.get("/api/signals/CVE-2026-7001").json()["root_product"] == "OpenSSL"
    assert client.get("/api/search?q=CVE-2026-7001").json()["count"] == 1
    assert client.get("/api/clusters").status_code == 200
    assert client.get("/api/sources").json()["count"] >= 34
    assert client.get("/api/feed/imminent.xml").status_code == 200
    assert client.get("/api/export.json").status_code == 200
    assert client.get("/api/export.csv").status_code == 200

    # Watchlist CRUD
    w = client.post("/api/watchlist", json={"kind": "product", "pattern": "openssl", "label": "OpenSSL core"})
    assert w.status_code == 201
    wid = w.json()["id"]
    assert client.get("/api/watchlist").json()["count"] == 1
    assert client.delete(f"/api/watchlist/{wid}").status_code == 200

    # Source dynamique PATCH & POST
    p = client.patch("/api/sources/poc_in_github", json={"enabled": True})
    assert p.status_code == 200 and p.json()["enabled"] is True
    c = client.post(
        "/api/sources",
        json={
            "source_id": "custom_cert_test",
            "name": "CERT Test",
            "category": "early",
            "parser": "rss_generic",
            "url": "https://example.org/rss.xml",
        },
    )
    assert c.status_code == 201
