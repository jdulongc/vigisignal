"""Tests SQLite WAL, migrations idempotentes, FTS5 BM25, snapshots/deltas et délais d'avance."""

from __future__ import annotations

from pathlib import Path

from app.services.analytics_service import AnalyticsService
from app.storage.database import Database, sanitize_fts5_query
from app.storage.repositories import Repository


def _sample_signal(key: str, score: int, level: str, title: str, root_product: str = "OpenSSL") -> dict:
    return {
        "signal_key": key,
        "cve_id": key if key.startswith("CVE-") else None,
        "title": title,
        "summary": "Vulnérabilité critique pré-authentification sur composant exposé",
        "score": score,
        "level": level,
        "emergence_score": score - 20,
        "intrinsic_score": 20,
        "is_pre_kev": True,
        "is_pre_nvd": True,
        "is_pre_certfr": True,
        "is_pre_cve": not key.startswith("CVE-"),
        "in_kev": False,
        "in_certfr": False,
        "nvd_status": "Awaiting Analysis",
        "cvss_score": 9.1,
        "epss_score": 0.31,
        "epss_percentile": 0.96,
        "epss_delta_7d": 0.12,
        "epss_delta_30d": 0.25,
        "epss_series": [{"date": "2026-12-23", "epss": 0.19}, {"date": "2026-12-30", "epss": 0.31}],
        "ssvc": {"exploitation": "poc", "automatable": "yes", "technical_impact": "total"},
        "cwes": ["CWE-787"],
        "root_vendor": "OpenSSL Project",
        "root_product": root_product,
        "root_cpe": "cpe:2.3:a:openssl:openssl:3.2:*:*:*:*:*:*:*",
        "root_purl": "pkg:generic/openssl",
        "attribution_source": "osv_purl",
        "downstream_vendors": ["Fortinet", "Red Hat"],
        "downstream_entries": [
            {"vendor": "Fortinet", "source_id": "fortinet_psirt", "url": "https://f.example"},
            {"vendor": "Red Hat", "source_id": "redhat_cve", "url": "https://r.example"},
        ],
        "sources": ["fortinet_psirt", "redhat_cve", "enisa_euvd"],
        "source_count": 3,
        "has_poc": True,
        "has_nuclei": False,
        "has_active_exploitation": False,
        "age_days": 3,
        "age_decay_applied": False,
        "reactivated_legacy": False,
        "watchlist_match": False,
        "score_breakdown": {"epss": 17, "lead_time": 11, "pre_cve": 0, "convergence": 16, "weaponization": 16, "surface_cwe": 14, "cluster": 0, "watchlist": 0, "reasons": ["Test reason"]},
        "first_published_at": "2026-12-27T10:00:00+00:00",
        "first_seen_at": "2026-12-27T11:00:00+00:00",
        "last_seen_at": "2026-12-30T10:00:00+00:00",
    }


def test_migrations_and_fts5_search_with_hyphens_and_accents(tmp_path: Path):
    db_file = tmp_path / "test.db"
    db = Database(db_file)
    assert "001_initial" in db.applied_migrations()
    assert "002_fts5_snapshots_alerting" in db.applied_migrations()
    assert "003_v3_core" in db.applied_migrations()
    assert "004_exec_summary_and_quota" in db.applied_migrations()
    assert "005_ai_enrichments" in db.applied_migrations()
    assert "006_finops_and_ai_v2" in db.applied_migrations()
    # Idempotence
    db2 = Database(db_file)
    assert len(db2.applied_migrations()) == 6

    repo = Repository(db)
    repo.upsert_signals([_sample_signal("CVE-2026-1234", 78, "Imminent", "Débordement mémoire OpenSSL")])

    assert sanitize_fts5_query("CVE-2026-1234") == '"CVE-2026-1234"'
    # Recherche CVE avec tirets
    r1 = repo.search_signals_fts("CVE-2026-1234")
    assert len(r1) == 1 and r1[0]["signal_key"] == "CVE-2026-1234"
    # Recherche avec accents français retirés
    r2 = repo.search_signals_fts("debordement memoire")
    assert len(r2) == 1
    # Recherche sur éditeur aval
    r3 = repo.search_signals_fts("Fortinet")
    assert len(r3) == 1


def test_snapshots_deltas_and_lead_times(tmp_path: Path):
    db = Database(tmp_path / "snap.db")
    repo = Repository(db)
    analytics = AnalyticsService(repo)

    s1 = _sample_signal("CVE-2026-1001", 55, "Émergent", "Faille initiale", "nginx")
    repo.upsert_signals([s1])
    repo.record_snapshots("run-1", [s1])

    s1_up = _sample_signal("CVE-2026-1001", 75, "Imminent", "Faille promue", "nginx")
    s2 = _sample_signal("CVE-2026-1002", 62, "Émergent", "Nouveau signal", "OpenJDK")
    repo.upsert_signals([s1_up, s2])
    repo.record_snapshots("run-2", [s1_up, s2])

    delta = analytics.get_deltas()
    assert delta["summary"]["new_count"] == 1
    assert delta["summary"]["promoted_count"] == 1
    assert delta["new_signals"][0]["signal_key"] == "CVE-2026-1002"
    assert delta["promoted"][0]["new_level"] == "Imminent"

    repo.record_sightings(
        [
            {"signal_key": "CVE-2026-1001", "source_id": "enisa_euvd", "source_category": "state", "published_at": "2026-12-25T00:00:00+00:00", "first_seen_at": "2026-12-25T01:00:00+00:00"},
            {"signal_key": "CVE-2026-1001", "source_id": "certfr_avis", "source_category": "state", "published_at": "2026-12-27T00:00:00+00:00", "first_seen_at": "2026-12-27T01:00:00+00:00"},
            {"signal_key": "CVE-2026-1001", "source_id": "cisa_kev", "source_category": "state", "published_at": "2026-12-28T00:00:00+00:00", "first_seen_at": "2026-12-28T01:00:00+00:00"},
        ]
    )
    lt = analytics.get_lead_times()
    assert lt["comparisons"]["first_vs_certfr"]["median_hours"] == 48.0
    assert lt["comparisons"]["first_vs_kev"]["median_hours"] == 72.0
