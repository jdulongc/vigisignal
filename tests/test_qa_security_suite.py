"""Suite automatisée QA Sécurité — VigiSignal v2.

Pilote les jeux de données synthétiques externes (JSON et CSV) situés dans `tests/qa_datasets/` :
1. Vrais signaux faibles (isolé, slow burn 30j, pré-CVE ZDI)
2. Bruit de fond réaliste (Patch Tuesday/WordPress, backports Linux, faux positifs isolés)
3. Données dégradées & cas limites (None, hors bornes, doublons, fuseaux mixtes, dates futures, burst)
4. Tests de non-régression de l'audit Critique/Haut (1 positif + 1 négatif par constat S1–S8 et A1–A3)

Exécution locale unique :
    python3 -m pytest -v
Ciblée QA uniquement :
    python3 -m pytest tests/test_qa_security_suite.py -v
"""

from __future__ import annotations

import csv
import itertools
import json
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from app.alerting.dispatcher import AlertDispatcher
from app.config import Settings
from app.domain.attribution import resolve_attribution
from app.domain.scoring import (
    SCORING_METRICS,
    compute_signal_score,
    parse_timestamp,
    reset_scoring_metrics,
)
from app.storage.database import Database
from app.storage.repositories import Repository

DATASETS_DIR = Path(__file__).resolve().parent / "qa_datasets"
SCORING_DATA = json.loads((DATASETS_DIR / "qa_scoring_scenarios.json").read_text(encoding="utf-8"))
ATTR_DATA = json.loads((DATASETS_DIR / "qa_attribution_scenarios.json").read_text(encoding="utf-8"))
BURST_CSV = DATASETS_DIR / "qa_burst_events.csv"


def _parse_iso(raw: str) -> datetime:
    dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _to_float_or_none(raw: str | None) -> float | None:
    if raw is None or not str(raw).strip():
        return None
    try:
        return float(raw)
    except ValueError:
        return None


@pytest.mark.parametrize(
    "scenario",
    SCORING_DATA["scenarios"],
    ids=[s["id"] for s in SCORING_DATA["scenarios"]],
)
def test_qa_scoring_and_alerting_scenario(scenario: dict[str, Any], tmp_path: Path) -> None:
    """Valide chaque scénario synthétique de scoring/alerting depuis qa_scoring_scenarios.json."""
    reset_scoring_metrics()
    ref_now = _parse_iso(scenario.get("reference_now") or SCORING_DATA["reference_now"])
    inp = dict(scenario["input"])
    exp = scenario["expected"]

    result = compute_signal_score(now=ref_now, **inp)
    bd = result["score_breakdown"]

    if "min_score" in exp:
        assert result["score"] >= exp["min_score"], f"{scenario['id']}: score={result['score']} < {exp['min_score']} ({bd})"
    if "max_score" in exp:
        assert result["score"] <= exp["max_score"], f"{scenario['id']}: score={result['score']} > {exp['max_score']} ({bd})"
    if "levels" in exp:
        assert result["level"] in exp["levels"], f"{scenario['id']}: level={result['level']} not in {exp['levels']} (score={result['score']})"
    if "age_days" in exp:
        assert result["age_days"] == exp["age_days"]
    if "min_age_days" in exp:
        assert result["age_days"] >= exp["min_age_days"]
    if "decay_factor" in exp:
        assert result["decay_factor"] == exp["decay_factor"]
    if "independent_org_count" in exp:
        assert result["independent_org_count"] == exp["independent_org_count"]
    for flag in ("is_pre_kev", "is_pre_nvd", "is_pre_certfr", "is_pre_cve", "data_stale", "age_decay_applied", "reactivated_legacy"):
        if flag in exp:
            assert result[flag] is exp[flag], f"{scenario['id']}: {flag}={result[flag]} != {exp[flag]}"
    for key, min_val in (exp.get("min_breakdown") or {}).items():
        assert bd[key] >= min_val, f"{scenario['id']}: breakdown[{key}]={bd[key]} < {min_val}"
    for key, exact_val in (exp.get("exact_breakdown") or {}).items():
        assert bd[key] == exact_val, f"{scenario['id']}: breakdown[{key}]={bd[key]} != {exact_val}"
    for mkey, min_val in (exp.get("min_metrics") or {}).items():
        assert SCORING_METRICS[mkey] >= min_val, f"{scenario['id']}: metric[{mkey}]={SCORING_METRICS[mkey]} < {min_val}"
    if "reason_contains" in exp:
        joined = " | ".join(bd["reasons"])
        assert exp["reason_contains"] in joined, f"{scenario['id']}: '{exp['reason_contains']}' absent de {joined}"
    if "reason_not_contains" in exp:
        joined = " | ".join(bd["reasons"])
        assert exp["reason_not_contains"] not in joined, f"{scenario['id']}: '{exp['reason_not_contains']}' trouvé dans {joined}"

    # Validation de bout en bout du déclenchement (ou non) dans AlertDispatcher
    if "alert_triggered" in exp:
        db_file = tmp_path / f"{scenario['id']}.db"
        repo = Repository(Database(db_file))
        sig_key = inp.get("cve_id") or f"PRECVE:{scenario['id']}"
        record = {
            "signal_key": sig_key,
            "cve_id": inp.get("cve_id"),
            "title": str(inp.get("title") or sig_key),
            "summary": str(inp.get("summary") or ""),
            "score": result["score"],
            "level": result["level"],
            "emergence_score": result["emergence_score"],
            "intrinsic_score": result["intrinsic_score"],
            "is_pre_kev": result["is_pre_kev"],
            "is_pre_nvd": result["is_pre_nvd"],
            "is_pre_certfr": result["is_pre_certfr"],
            "is_pre_cve": result["is_pre_cve"],
            "in_kev": bool(inp.get("in_kev")),
            "in_certfr": bool(inp.get("in_certfr")),
            "root_vendor": "TestVendor",
            "root_product": str(inp.get("root_component_name") or "TestProduct"),
            "downstream_vendors": inp.get("downstream_vendors") or [],
            "sources": [s for s in inp.get("sources") or [] if s],
            "source_count": len([s for s in inp.get("sources") or [] if s]),
            "score_breakdown": bd,
            "first_published_at": inp.get("first_published_at"),
            "first_seen_at": ref_now.isoformat(),
            "last_seen_at": ref_now.isoformat(),
        }
        repo.upsert_signals([record])
        dispatcher = AlertDispatcher(Settings(db_path=db_file), repo)
        threshold = int(exp.get("alert_threshold", 70))
        dispatch_res = dispatcher.dispatch(
            min_score=threshold,
            dry_run=True,
            extra_targets={"slack": "https://hooks.slack.example/qa"},
        )
        expected_sent = 1 if exp["alert_triggered"] else 0
        assert dispatch_res["sent"] == expected_sent, (
            f"{scenario['id']}: attendu sent={expected_sent}, obtenu={dispatch_res['sent']} "
            f"(score={result['score']}, seuil={threshold})"
        )


@pytest.mark.parametrize(
    "scenario",
    ATTR_DATA["scenarios"],
    ids=[s["id"] for s in ATTR_DATA["scenarios"]],
)
def test_qa_attribution_scenario(scenario: dict[str, Any]) -> None:
    """Valide chaque scénario d'attribution racine vs aval depuis qa_attribution_scenarios.json."""
    inp = scenario["input"]
    exp = scenario["expected"]
    attr = resolve_attribution(**inp)

    for field in ("root_vendor", "root_product", "canonical_key", "root_cpe", "root_purl"):
        if field in exp:
            assert getattr(attr, field) == exp[field], f"{scenario['id']}: {field}={getattr(attr, field)!r} != {exp[field]!r}"
    if "downstream_vendors" in exp:
        assert attr.downstream_vendors == exp["downstream_vendors"], (
            f"{scenario['id']}: downstream={attr.downstream_vendors} != {exp['downstream_vendors']}"
        )


def test_qa_edge_attribution_permutation_invariance() -> None:
    """QA-EDGE-ATTR-ORDER : 10 items avec None, type invalide et 9e item porteur du composant -> invariant par permutation."""
    items = [
        {
            "source_id": f"src_{i}",
            "title": None,
            "vendor_hint": ["invalid_list"],
            "published_at": f"2026-12-{10 + i:02d}T00:00:00Z",
        }
        for i in range(8)
    ]
    items.append({"source_id": "fortinet_psirt", "title": "OpenSSL heap overflow", "vendor_hint": "Fortinet", "first_seen_at": "2026-12-20T10:00:00Z"})
    items.append({"source_id": "fortinet_psirt", "title": "OpenSSL heap update", "vendor_hint": "Fortinet", "first_seen_at": "2026-12-18T05:00:00Z"})

    base = resolve_attribution(title="Security advisory", summary="Details", items=items, cpes=[], purls=[])
    assert base.root_product == "OpenSSL"
    assert base.downstream_entries[0]["first_seen_at"] == "2026-12-18T05:00:00Z"

    for perm in itertools.islice(itertools.permutations(items), 15):
        got = resolve_attribution(title="Security advisory", summary="Details", items=list(perm), cpes=[], purls=[])
        assert got.canonical_key == base.canonical_key
        assert got.downstream_vendors == base.downstream_vendors
        assert got.downstream_entries[0]["first_seen_at"] == "2026-12-18T05:00:00Z"


def test_qa_csv_burst_slow_burn_degraded_and_deduplication(tmp_path: Path) -> None:
    """QA-CSV-PIPELINE : ingestion CSV désordonné (131 lignes), burst rare, slow burn, bruit Inconnu, FTS5 et dédup alertes."""
    reset_scoring_metrics()
    ref_now = datetime(2026, 12, 30, 12, 0, 0, tzinfo=timezone.utc)
    cut_7 = ref_now - timedelta(days=7)
    cut_30 = ref_now - timedelta(days=30)

    with BURST_CSV.open("r", encoding="utf-8") as f:
        raw_rows = list(csv.DictReader(f))
    assert len(raw_rows) == 131

    # Agrégation avec déduplication par (cve_id, source_id, title)
    seen_events: set[tuple[str, str, str]] = set()
    groups: dict[str, dict[str, Any]] = {}
    duplicates_skipped = 0

    for row in raw_rows:
        sig_key = (row["cve_id"] or "").strip().upper() or f"PRECVE:{row['source_id']}:{row['title'][:40]}"
        dedup_key = (sig_key, (row["source_id"] or "").strip().lower(), (row["title"] or "").strip())
        if dedup_key in seen_events:
            duplicates_skipped += 1
            continue
        seen_events.add(dedup_key)

        pub_dt = parse_timestamp(row["published_at"], now=ref_now)
        grp = groups.setdefault(
            sig_key,
            {
                "cve_id": (row["cve_id"] or "").strip().upper() or None,
                "title": row["title"] or sig_key,
                "summary": row["summary"] or "",
                "sources": [],
                "cvss_score": _to_float_or_none(row["cvss_score"]),
                "cwes": [row["cwe"]] if row["cwe"] else [],
                "root_component": row["root_component"] or "Inconnu",
                "epss_score": _to_float_or_none(row["epss_score"]),
                "epss_delta_7d": _to_float_or_none(row["epss_delta_7d"]),
                "first_published_at": pub_dt,
                "scenario_group": row["scenario_group"],
            },
        )
        grp["sources"].append(row["source_id"])

    assert duplicates_skipped == 2  # 2 doublons exacts injectés dans le burst

    # Comptage 7j / 30j par composant racine (en excluant Inconnu)
    c7: dict[str, int] = defaultdict(int)
    c30: dict[str, int] = defaultdict(int)
    for grp in groups.values():
        comp = grp["root_component"]
        dt = grp["first_published_at"]
        if not dt:
            continue
        if dt >= cut_30:
            c30[comp] += 1
        if dt >= cut_7:
            c7[comp] += 1

    # Baselines synthétiques réalistes (WordPress habitué à ~70/7j, acme_edge_vpn et libsecure_tls à 0/7j)
    baselines = {"WordPress": (70.0, 8.0), "acme_edge_vpn": (0.0, 1.0), "libsecure_tls": (0.0, 1.0), "Inconnu": (0.0, 1.0)}

    scored_signals: list[dict[str, Any]] = []
    by_group: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for key, grp in groups.items():
        comp = grp["root_component"]
        med, mad = baselines.get(comp, (0.0, 1.0))
        res = compute_signal_score(
            cve_id=grp["cve_id"],
            title=grp["title"],
            summary=grp["summary"],
            sources=grp["sources"],
            downstream_vendors=[],
            in_kev=("cisa_kev" in {s.lower() for s in grp["sources"]}),
            in_certfr=False,
            nvd_fresh=True,
            cvss_score=grp["cvss_score"],
            epss_score=grp["epss_score"],
            epss_delta_7d=grp["epss_delta_7d"],
            cwes=grp["cwes"],
            root_component_name=comp,
            cluster_count_7d=c7[comp],
            cluster_count_30d=c30[comp],
            cluster_baseline_median_7d=med,
            cluster_baseline_mad_7d=mad,
            first_published_at=grp["first_published_at"],
            now=ref_now,
        )
        rec = {
            "signal_key": key,
            "cve_id": grp["cve_id"],
            "title": grp["title"],
            "summary": grp["summary"],
            "score": res["score"],
            "level": res["level"],
            "emergence_score": res["emergence_score"],
            "intrinsic_score": res["intrinsic_score"],
            "is_pre_kev": res["is_pre_kev"],
            "is_pre_nvd": res["is_pre_nvd"],
            "is_pre_certfr": res["is_pre_certfr"],
            "is_pre_cve": res["is_pre_cve"],
            "in_kev": ("cisa_kev" in {s.lower() for s in grp["sources"]}),
            "in_certfr": False,
            "root_vendor": comp,
            "root_product": comp,
            "downstream_vendors": [],
            "sources": sorted(set(grp["sources"])),
            "source_count": len(set(grp["sources"])),
            "score_breakdown": res["score_breakdown"],
            "first_published_at": grp["first_published_at"].isoformat() if grp["first_published_at"] else None,
            "first_seen_at": ref_now.isoformat(),
            "last_seen_at": ref_now.isoformat(),
        }
        scored_signals.append(rec)
        by_group[grp["scenario_group"]].append(rec)

    # Assertions métier par groupe
    # 1. Burst sur composant rare acme_edge_vpn (mono-source) : anomalie détectée (cluster >= 5) et score >= 40
    assert all(s["score_breakdown"]["cluster"] >= 5 for s in by_group["QA-BURST-RARE"])
    assert all(s["score"] >= 40 for s in by_group["QA-BURST-RARE"])

    # 2. Slow burn sur 25j libsecure_tls : tendance lente détectée (cluster >= 3)
    assert all(s["score_breakdown"]["cluster"] >= 3 for s in by_group["QA-SLOW-BURN"])

    # 3. Burst bruit sur Inconnu : 0 point cluster et aucune alerte
    assert all(s["score_breakdown"]["cluster"] == 0 for s in by_group["QA-NOISE-UNKNOWN"])
    assert all(s["score"] < 28 for s in by_group["QA-NOISE-UNKNOWN"])

    # 4. Baseline légitime WordPress : 0 point cluster et aucune alerte
    assert all(s["score_breakdown"]["cluster"] == 0 for s in by_group["QA-LEGIT-BASELINE"])
    assert all(s["score"] < 28 for s in by_group["QA-LEGIT-BASELINE"])

    # 5. Lignes dégradées : pas de crash, métriques d'anomalie incrémentées, tiret Unicode détecté
    assert SCORING_METRICS["invalid_epss"] >= 2
    assert SCORING_METRICS["date_parse_failures"] >= 2
    unicode_rec = next(s for s in by_group["QA-DEGRADED"] if "2026" in s["title"])
    assert unicode_rec["is_pre_cve"] is False

    # 6. Persistance SQLite WAL + recherche FTS5 + déduplication AlertDispatcher
    db_file = tmp_path / "qa_burst.db"
    repo = Repository(Database(db_file))
    repo.upsert_signals(scored_signals)
    assert repo.count_signals() == len(scored_signals)
    assert len(repo.search_signals_fts("acme_edge_vpn")) == 6
    assert len(repo.search_signals_fts("CVE-2026-96003")) == 1

    dispatcher = AlertDispatcher(Settings(db_path=db_file), repo)
    extra = {"slack": "https://hooks.slack.example/qa-burst"}
    first = dispatcher.dispatch(min_score=40, dry_run=True, extra_targets=extra)
    assert first["sent"] == 6  # Uniquement les 6 vrais signaux du burst rare (0 bruit WordPress/Inconnu)
    second = dispatcher.dispatch(min_score=40, dry_run=True, extra_targets=extra)
    assert second["sent"] == 0
    assert second["skipped_duplicate"] == 6
