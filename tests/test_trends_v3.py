"""Tests unitaires et d'intégration de l'onglet Tendances v3 (P1 + P2 + P3)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from app.api.main import create_app
from app.config import Settings
from app.services.metrics_service import MetricsService
from app.storage.database import Database
from app.storage.v3_repository import V3Repository


def _make_signal(
    key: str,
    *,
    lane: str = "early_signal",
    expl: str = "likely",
    impact: str = "critical",
    kev_state: str = "no",
    cvss: float | None = 9.0,
    epss: float | None = 0.25,
    delta_7d: float | None = 0.08,
    delta_30d: float | None = 0.15,
    series: list[dict] | None = None,
    vendor: str = "Acme",
    product: str = "Gateway",
    downstream: list[str] | None = None,
    cwes: list[str] | None = None,
    first_published_at: str = "2026-12-28T00:00:00+00:00",
    last_seen_at: str = "2027-01-01T10:00:00+00:00",
    changes: list[dict] | None = None,
) -> dict:
    return {
        "signal_key": key,
        "cve_id": key,
        "title": f"Vuln {key}",
        "title_plain": f"Vuln {key}",
        "summary": "Test summary",
        "lane": lane,
        "priority_rank": 150,
        "exploitation": {"level": expl, "why": "Test", "evidence_ids": []},
        "impact": {"level": impact, "why": "Test"},
        "confidence": {"level": "high", "primary_sources": 2, "contradictions": []},
        "status_refs": {
            "kev": {"state": kev_state, "date": "2027-01-01" if kev_state == "yes" else None},
            "certfr": {"state": "unknown", "url": None},
            "nvd": {"state": "present"},
            "epss": {
                "value": epss,
                "percentile": 0.9 if epss is not None else None,
                "delta_7d": delta_7d,
                "delta_30d": delta_30d,
                "as_of": "2027-01-01" if epss is not None else None,
                "state": "ok" if epss is not None else "not_fetched",
                "series": series or [],
            },
            "patch": {"state": "unknown", "version": None},
        },
        "product": {
            "vendor": vendor,
            "name": product,
            "cpe": None,
            "purl": None,
            "attribution_source": "osv_purl",
            "downstream_vendors": downstream or [],
        },
        "cvss_score": cvss,
        "cvss_vector": "CVSS:3.1/AV:N/PR:N/UI:N" if cvss is not None else None,
        "cwes": cwes or [],
        "sources": ["osv_dev"],
        "source_count": 1,
        "changes_since_last_run": changes or [],
        "observation_window": {"from": "2026-12-28", "to": "2027-01-01"},
        "suggested_action": "verify_exposure",
        "watchlist_match": False,
        "ai_summary": None,
        "provenance": {"rules_version": "2027.01.1", "run_id": "run-2", "computed_at": "2027-01-01T12:00:00+00:00"},
        "first_published_at": first_published_at,
        "first_seen_at": first_published_at,
        "last_seen_at": last_seen_at,
        "_has_verified_poc": expl in ("poc", "likely", "confirmed"),
    }


def test_trends_p1_p2_p3_analytics(tmp_path: Path) -> None:
    db = Database(tmp_path / "trends.db")
    db.initialize()
    repo = V3Repository(db)

    repo.replace_kev_catalog(
        [
            {
                "cve_id": "CVE-2026-0001",
                "vendor_project": "Acme",
                "product": "Gateway",
                "vulnerability_name": "RCE",
                "date_added": "2027-01-01",
                "due_date": "2027-01-10",
                "known_ransomware": 1,
                "short_description": "Ransomware exploited",
            }
        ],
        "2027-01-02T00:00:00+00:00",
    )

    signals = [
        _make_signal(
            "CVE-2026-0001",
            lane="confirmed_exploited",
            expl="confirmed",
            impact="critical",
            kev_state="yes",
            cvss=9.8,
            epss=0.80,
            delta_7d=0.20,
            delta_30d=0.40,
            series=[
                {"date": "2026-12-20", "epss": 0.40},
                {"date": "2027-01-01", "epss": 0.80},
            ],
            downstream=["Fortinet", "Cisco"],
            cwes=["CWE-78"],
            first_published_at="2026-11-01T00:00:00+00:00",  # > 30j -> réactivation !
            changes=[{"type": "kev_added", "label": "Ajouté à CISA KEV"}],
        ),
        _make_signal(
            "CVE-2026-0002",
            lane="early_signal",
            expl="poc",
            impact="medium",
            cvss=6.5,
            epss=0.20,
            delta_7d=0.05,
            delta_30d=0.09,
            series=[
                {"date": "2026-12-28", "epss": 0.15},
                {"date": "2026-12-25", "epss": 0.11},  # volontairement désordonné
                {"date": "2027-01-01", "epss": 0.20},
            ],
            vendor="OpenSSL",
            product="libssl",
            downstream=["Fortinet"],
            cwes=["CWE-78", "CWE-787"],
            first_published_at="2026-12-30T00:00:00+00:00",
        ),
        _make_signal(
            "CVE-2026-0003",
            lane="context",
            expl="none",
            impact="unknown",
            cvss=None,
            epss=None,
            delta_7d=None,
            delta_30d=None,
            vendor="Inconnu",
            product="Non identifié",
            first_published_at="2026-12-20T00:00:00+00:00",
        ),
    ]
    repo.replace_active_signals_v3(signals, "run-2", "2027-01-02T00:00:00+00:00")

    # Simuler deux runs dans signal_snapshots_v3 pour tester les promotions
    with db.session() as conn:
        conn.execute(
            """
            INSERT INTO signal_snapshots_v3(
                run_id, snapshot_date, signal_key, lane, priority_rank,
                exploitation_level, impact_level, kev_state, epss_value,
                has_verified_poc, primary_sources_count, rules_version, captured_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            ("run-1", "2026-12-29", "CVE-2026-0001", "early_signal", 100, "likely", "critical", "no", 0.5, 0, 1, "2027.01.1", "2026-12-29T10:00:00+00:00"),
        )
        conn.execute(
            """
            INSERT INTO signal_snapshots_v3(
                run_id, snapshot_date, signal_key, lane, priority_rank,
                exploitation_level, impact_level, kev_state, epss_value,
                has_verified_poc, primary_sources_count, rules_version, captured_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            ("run-2", "2027-01-01", "CVE-2026-0001", "confirmed_exploited", 200, "confirmed", "critical", "yes", 0.8, 1, 2, "2027.01.1", "2027-01-01T10:00:00+00:00"),
        )

    now = datetime(2027, 1, 2, 10, 0, 0, tzinfo=timezone.utc)
    trends = MetricsService(repo).get_trends(now=now, window_days=30)

    assert len(trends["days"]) == 30
    assert len(trends["series_90d"]) == 90
    assert trends["kpis"]["total_active"] == 3
    assert trends["kpis"]["kev_count"] == 1
    assert trends["kpis"]["kev_ransomware_count"] == 1
    assert trends["kpis"]["kev_due_soon_count"] == 1
    assert trends["kpis"]["coverage"]["without_cvss"] == 1
    assert trends["kpis"]["coverage"]["unidentified_product"] == 1
    assert trends["unidentified_product_count"] == 1

    # Matrice Exploitation × Impact
    eim = trends["exploitation_impact_matrix"]
    assert eim["cells"]["confirmed"]["critical"]["count"] == 1
    assert eim["cells"]["confirmed"]["critical"]["kev"] == 1
    assert eim["cells"]["poc"]["medium"]["count"] == 1

    # Matrice CVSS × EPSS méta / quadrants
    meta = trends["cvss_epss_meta"]
    assert meta["with_both"] == 2
    assert meta["missing_both"] == 1
    assert meta["quadrants"]["critical_priority"] == 1
    assert meta["quadrants"]["stealth_exploit"] == 1

    # Trajectoires EPSS triées chronologiquement
    t2 = next(t for t in trends["epss_trajectories_7d"] if t["signal_key"] == "CVE-2026-0002")
    assert [p["date"] for p in t2["series"]] == ["2026-12-25", "2026-12-28", "2027-01-01"]
    assert len(trends["epss_trajectories_30d"]) == 2

    # CWE & éditeurs aval
    assert trends["top_cwe"][0]["cwe"] == "CWE-78"
    assert trends["top_cwe"][0]["total"] == 2
    assert trends["top_downstream"][0]["name"] == "Fortinet"
    assert trends["top_downstream"][0]["total"] == 2
    assert len(trends["heatmap_14d"]["days"]) == 14

    # Cycle de vie (promotions + réactivations)
    lc = trends["lifecycle"]
    assert lc["has_history"] is True
    assert lc["counts"]["early_to_confirmed"] == 1
    assert lc["counts"]["new_kev"] == 1
    assert lc["counts"]["new_poc"] == 1
    assert lc["counts"]["reactivated"] == 1
    assert lc["recent_promotions"][0]["signal_key"] == "CVE-2026-0001"
    assert lc["reactivations"][0]["signal_key"] == "CVE-2026-0001"


def test_trends_api_days_param(tmp_path: Path) -> None:
    cfg = Settings(
        db_path=tmp_path / "api_trends.db",
        sources_yaml=Path(__file__).resolve().parent.parent / "config" / "sources.yaml",
    )
    app = create_app(cfg)
    client = TestClient(app)

    r30 = client.get("/api/v3/trends", params={"days": 30})
    assert r30.status_code == 200
    assert len(r30.json()["days"]) == 30

    r_bad = client.get("/api/v3/trends", params={"days": 365})
    assert r_bad.status_code == 422
