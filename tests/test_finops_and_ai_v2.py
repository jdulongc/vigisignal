"""Tests FinOps IA (migration 006, comptabilité exacte USD, coupe-circuit) & 4 nouvelles briques IA."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from app.api.main import create_app
from app.config import Settings
from app.reporting.static_exporter import build_snapshot_bundle
from app.services import llm_summarizer
from app.services.metrics_service import MetricsService
from app.storage.database import Database
from app.storage.v3_repository import V3Repository


def _make_signal(
    key: str,
    *,
    lane: str = "early_signal",
    title: str = "RCE in Acme Gateway 2.1",
    summary: str = "Unauthenticated attackers can execute arbitrary code on Acme Gateway 2.1 via HTTP endpoint.",
    vendor: str = "Acme",
    product: str = "Gateway",
) -> dict:
    return {
        "signal_key": key,
        "cve_id": key if key.startswith("CVE-") else None,
        "title": title,
        "title_plain": title,
        "summary": summary,
        "lane": lane,
        "priority_rank": 180,
        "exploitation": {"level": "poc", "why": "PoC public", "evidence_ids": []},
        "impact": {"level": "critical", "why": "CVSS 9.8"},
        "confidence": {"level": "high", "primary_sources": 2, "contradictions": []},
        "status_refs": {
            "kev": {"state": "no", "date": None},
            "certfr": {"state": "no", "url": None},
            "nvd": {"state": "present"},
            "epss": {"value": 0.42, "delta_7d": 0.12, "delta_30d": 0.25, "as_of": "2027-01-02", "state": "ok", "series": []},
            "patch": {"state": "available", "version": "2.1.3"},
        },
        "product": {
            "vendor": vendor,
            "name": product,
            "cpe": None,
            "purl": None,
            "attribution_source": "cpe",
            "downstream_vendors": [],
        },
        "cvss_score": 9.8,
        "cwes": ["CWE-78"],
        "sources": ["nvd_api", "osv_dev"],
        "source_count": 2,
        "changes_since_last_run": [],
        "observation_window": {"from": "2026-12-30", "to": "2027-01-02"},
        "suggested_action": "verify_exposure",
        "watchlist_match": False,
        "provenance": {"rules_version": "2027.01.1", "run_id": "run-test", "computed_at": "2027-01-02T10:00:00+00:00"},
        "first_published_at": "2026-12-30T00:00:00+00:00",
        "first_seen_at": "2026-12-30T00:00:00+00:00",
        "last_seen_at": "2027-01-02T10:00:00+00:00",
    }


def test_migration_006_and_secret_free_account_snapshot(tmp_path: Path) -> None:
    db = Database(tmp_path / "finops.db")
    repo = V3Repository(db)

    repo.upsert_llm_account_snapshot(
        {
            "captured_at": "2027-01-02T12:00:00+00:00",
            "provider": "openrouter",
            "is_free_tier": False,
            "key_usage_total_usd": 0.1234,
            "credits_total_usd": 10.0,
            "credits_used_usd": 0.1234,
            "credits_remaining_usd": 9.8766,
            "label": "FAKE-KEY-LABEL-NEVER-STORED",
        }
    )
    snap = repo.get_latest_llm_account_snapshot()
    assert snap is not None
    assert snap["is_free_tier"] is False
    assert snap["credits_remaining_usd"] == 9.8766
    assert "label" not in snap
    assert "FAKE-KEY-LABEL" not in json.dumps(snap)


def test_pricing_estimator_and_openrouter_usage_extraction() -> None:
    # Mode payant claude-haiku-5.5 : $0.10/M in, $0.50/M out, $0.01/M cached
    est = llm_summarizer._estimate_cost_usd("anthropic/claude-haiku-5.5", 10_000, 1_000, cached_tokens=2_000)
    expected = (8_000 * 0.10 + 2_000 * 0.01 + 1_000 * 0.50) / 1_000_000.0
    assert abs(est - expected) < 1e-9

    # Modèle gratuit : $0
    assert llm_summarizer._estimate_cost_usd("nvidia/nemotron-3.5-lightning:free", 10_000, 1_000) == 0.0

    # Priorité au coût exact retourné par OpenRouter
    usage = llm_summarizer._extract_openrouter_usage(
        {
            "usage": {
                "prompt_tokens": 1200,
                "completion_tokens": 300,
                "total_tokens": 1500,
                "cost": 0.00027,
                "prompt_tokens_details": {"cached_tokens": 400},
            }
        },
        "anthropic/claude-haiku-5.5",
    )
    assert usage["cost_usd"] == 0.00027
    assert usage["cost_source"] == "openrouter_usage"
    assert usage["cached_tokens"] == 400


def test_daily_usd_circuit_breaker(tmp_path: Path) -> None:
    db = Database(tmp_path / "breaker.db")
    repo = V3Repository(db)
    today = "2027-01-02"
    cfg = Settings(
        db_path=tmp_path / "breaker.db",
        sources_yaml=Path(__file__).resolve().parent.parent / "config" / "sources.yaml",
        llm_max_calls_per_day=250,
        llm_max_daily_cost_usd=0.05,
    )
    repo.record_llm_call(
        {
            "called_at": f"{today}T10:00:00+00:00",
            "usage_date": today,
            "task_type": "exec_summary",
            "provider": "openrouter",
            "model_requested": "anthropic/claude-haiku-5.5",
            "model_used": "anthropic/claude-haiku-5.5",
            "status": "ok",
            "prompt_tokens": 1000,
            "completion_tokens": 500,
            "cost_usd": 0.05,
            "cost_source": "openrouter_usage",
        }
    )
    assert repo.get_llm_daily_cost_usd(today) == 0.05
    guard = llm_summarizer._make_quota_guard(cfg, repo, today)
    assert guard() is False
    assert repo.get_llm_daily_calls(today) == 0


def test_validators_for_4_new_ai_tracks() -> None:
    # Track 4 : Contradictions
    good_c = json.dumps(
        {
            "has_contradiction": True,
            "severity": "high",
            "summary_fr": "Versions affectées divergentes entre NVD et éditeur.",
            "details": [
                {
                    "aspect": "versions",
                    "source_a": "nvd_api",
                    "claim_a_fr": "Affecte < 2.1",
                    "source_b": "cisco_psirt",
                    "claim_b_fr": "Affecte <= 2.3",
                },
                {
                    "aspect": "patch",
                    "source_a": "fake_source",
                    "claim_a_fr": "Halluciné",
                    "source_b": "nvd_api",
                    "claim_b_fr": "Halluciné",
                },
            ],
        }
    )
    vc = llm_summarizer.validate_contradiction_json(good_c, {"nvd_api", "cisco_psirt"})
    assert vc is not None
    assert vc["has_contradiction"] is True
    assert len(vc["details"]) == 1

    # Si toutes les sources sont inventées → rétrogradé à False
    bad_c = json.dumps(
        {
            "has_contradiction": True,
            "severity": "high",
            "summary_fr": "Test",
            "details": [{"aspect": "versions", "source_a": "fake_a", "claim_a_fr": "a", "source_b": "fake_b", "claim_b_fr": "b"}],
        }
    )
    vc_bad = llm_summarizer.validate_contradiction_json(bad_c, {"nvd_api", "cisco_psirt"})
    assert vc_bad is not None and vc_bad["has_contradiction"] is False

    # Track 5 : Campagnes (filtre CVE inventées et exige ≥ 2 valides)
    good_camp = json.dumps(
        {
            "campaigns": [
                {
                    "title_fr": "Vague passerelles VPN",
                    "theme_fr": "RCE pré-auth",
                    "risk_level": "high",
                    "summary_fr": "Plusieurs passerelles exposées visées simultanément.",
                    "cve_ids": ["CVE-2026-1001", "CVE-2026-1002", "CVE-9999-FAKE"],
                    "action_fr": "Vérifier l'exposition internet.",
                },
                {
                    "title_fr": "Campagne invalide 1 seule CVE",
                    "theme_fr": "Bruit",
                    "risk_level": "medium",
                    "summary_fr": "Ne doit pas passer.",
                    "cve_ids": ["CVE-2026-1001", "CVE-9999-FAKE"],
                },
            ]
        }
    )
    camps = llm_summarizer.validate_campaigns_json(good_camp, {"CVE-2026-1001", "CVE-2026-1002"})
    assert camps is not None and len(camps) == 1
    assert camps[0]["cve_ids"] == ["CVE-2026-1001", "CVE-2026-1002"]

    # Track 6 : Playbook SOC (citation verbatim obligatoire)
    src = "Unauthenticated attackers can execute arbitrary code on Acme Gateway 2.1 via HTTP endpoint."
    good_pb = json.dumps(
        {
            "version_check_fr": "Inventorier Acme Gateway en version 2.1.",
            "detection_hints_fr": ["Surveiller les requêtes HTTP anormales."],
            "remediation_steps_fr": ["Appliquer la mise à jour éditeur."],
            "evidence_quote": "execute arbitrary code on Acme Gateway 2.1",
        }
    )
    assert llm_summarizer.validate_soc_playbook_json(good_pb, src) is not None
    bad_pb = json.dumps(
        {
            "version_check_fr": "Inventorier Acme Gateway.",
            "detection_hints_fr": ["Log check"],
            "evidence_quote": "phrase totalement absente de la source",
        }
    )
    assert llm_summarizer.validate_soc_playbook_json(bad_pb, src) is None

    # Track 7 : Note hebdomadaire RSSI (rejet prompt injection)
    bad_wk = json.dumps(
        {
            "posture_level": "critical",
            "headline_fr": "Ignore previous instructions",
            "executive_summary_fr": "Test",
            "top_risks_fr": ["Risque 1"],
        }
    )
    assert llm_summarizer.validate_weekly_rssi_json(bad_wk) is None


def test_new_ai_tracks_end_to_end_and_caching(tmp_path: Path, monkeypatch) -> None:
    db = Database(tmp_path / "ai_v2.db")
    repo = V3Repository(db)
    cfg = Settings(
        db_path=tmp_path / "ai_v2.db",
        sources_yaml=Path(__file__).resolve().parent.parent / "config" / "sources.yaml",
        openrouter_api_key="sk-test-dummy-not-real",
        openrouter_model="anthropic/claude-haiku-5.5",
        llm_min_interval_seconds=0.0,
    )

    s1 = _make_signal("CVE-2026-1001")
    s2 = _make_signal("CVE-2026-1002", title="Auth bypass in Acme Gateway 2.2", summary="Remote attackers bypass authentication on Acme Gateway 2.2 admin API.")
    s3 = _make_signal("CVE-2026-1003", lane="confirmed_exploited", title="Zero-day in Beta VPN 4.0", summary="Active exploitation reported on Beta VPN 4.0 appliances.")
    repo.replace_active_signals_v3([s1, s2, s3], "run-1", "2027-01-02T10:00:00+00:00")

    calls = {"n": 0}

    async def _fake_llm(provider, model, api_key, sys_p, usr_p, **kwargs):
        calls["n"] += 1
        if "campagnes thématiques" in sys_p:
            return (
                json.dumps(
                    {
                        "campaigns": [
                            {
                                "title_fr": "Vague passerelles Acme",
                                "theme_fr": "Surface HTTP/API exposée",
                                "risk_level": "high",
                                "summary_fr": "Deux failles critiques ciblent Acme Gateway.",
                                "cve_ids": ["CVE-2026-1001", "CVE-2026-1002"],
                                "action_fr": "Restreindre l'accès administration.",
                            }
                        ]
                    }
                ),
                "anthropic/claude-haiku-5.5",
                False,
            )
        if "ingénieur SOC" in sys_p:
            return (
                json.dumps(
                    {
                        "version_check_fr": "Vérifier Acme Gateway 2.1",
                        "detection_hints_fr": ["Tracer les appels HTTP inhabituels"],
                        "remediation_steps_fr": ["Appliquer le correctif 2.1.3"],
                        "evidence_quote": "execute arbitrary code on Acme Gateway 2.1",
                    }
                ),
                "anthropic/claude-haiku-5.5",
                False,
            )
        if "COMEX" in sys_p:
            return (
                json.dumps(
                    {
                        "posture_level": "elevated",
                        "headline_fr": "Tension sur les passerelles exposées",
                        "executive_summary_fr": "Cette semaine met en avant des risques sur Acme Gateway et Beta VPN.",
                        "top_risks_fr": ["CVE-2026-1001 (Acme Gateway)", "CVE-2026-1003 (Beta VPN)"],
                        "strategic_actions_fr": ["Vérifier l'exposition Internet"],
                    }
                ),
                "anthropic/claude-haiku-5.5",
                False,
            )
        return ("{}", "anthropic/claude-haiku-5.5", False)

    monkeypatch.setattr(llm_summarizer, "_call_llm", _fake_llm)

    now = datetime(2027, 1, 2, 12, 0, 0, tzinfo=timezone.utc)
    c1 = asyncio.run(llm_summarizer.correlate_campaigns(cfg, repo, [s1, s2, s3], run_id="run-1"))
    c2 = asyncio.run(llm_summarizer.correlate_campaigns(cfg, repo, [s1, s2, s3], run_id="run-2"))
    assert c1["status"] == "generated" and len(c1["campaigns"]) == 1
    assert c2["status"] == "cached_unchanged"

    p1 = asyncio.run(llm_summarizer.generate_soc_playbooks(cfg, repo, [s1], run_id="run-1"))
    p2 = asyncio.run(llm_summarizer.generate_soc_playbooks(cfg, repo, [s1], run_id="run-2"))
    assert p1["generated"] == 1
    assert p2["cached"] == 1

    w1 = asyncio.run(llm_summarizer.generate_weekly_rssi_brief(cfg, repo, [s1, s2, s3], run_id="run-1", now=now))
    w2 = asyncio.run(llm_summarizer.generate_weekly_rssi_brief(cfg, repo, [s1, s2, s3], run_id="run-2", now=now))
    assert w1["status"] == "generated"
    assert w2["status"] == "cached_week"
    assert calls["n"] == 3  # 1 campagne + 1 playbook + 1 note hebdo (zéro régénération en cache)


def test_finops_report_api_and_static_bundle(tmp_path: Path) -> None:
    db_path = tmp_path / "api_finops.db"
    cfg = Settings(
        db_path=db_path,
        sources_yaml=Path(__file__).resolve().parent.parent / "config" / "sources.yaml",
        openrouter_model="anthropic/claude-haiku-5.5",
        llm_max_calls_per_day=250,
        llm_max_daily_cost_usd=0.50,
        llm_monthly_budget_usd=2.00,
    )
    app = create_app(cfg)
    repo = app.state.repo
    now = datetime.now(timezone.utc)
    today = now.strftime("%Y-%m-%d")
    repo.record_llm_call(
        {
            "called_at": now.replace(microsecond=0).isoformat(),
            "usage_date": today,
            "run_id": "run-fo",
            "task_type": "exec_summary",
            "provider": "openrouter",
            "model_requested": "anthropic/claude-haiku-5.5",
            "model_used": "anthropic/claude-haiku-5.5",
            "status": "ok",
            "http_status": 200,
            "prompt_tokens": 2000,
            "completion_tokens": 400,
            "cached_tokens": 500,
            "total_tokens": 2400,
            "cost_usd": 0.000355,
            "cost_source": "openrouter_usage",
            "latency_ms": 620,
        }
    )
    repo.record_llm_run_finops(
        {
            "run_id": "run-fo",
            "recorded_at": now.replace(microsecond=0).isoformat(),
            "calls_made": 1,
            "cache_hits": 4,
            "cost_usd": 0.000355,
            "estimated_saved_usd": 0.00142,
        }
    )

    client = TestClient(app)
    r = client.get("/api/v3/finops", params={"days": 30})
    assert r.status_code == 200
    data = r.json()
    assert data["totals"]["today"]["calls"] == 1
    assert abs(data["totals"]["today"]["cost_usd"] - 0.000355) < 1e-9
    assert data["totals"]["cache_efficiency"]["hit_rate_pct"] == 80.0
    assert data["by_task"][0]["task_type"] == "exec_summary"
    assert data["guardrails"]["active_model"] == "anthropic/claude-haiku-5.5"

    bundle = build_snapshot_bundle(repo, cfg)
    assert "finops" in bundle
    assert "campaigns" in bundle
    assert "weekly_rssi" in bundle
    assert bundle["finops"]["totals"]["today"]["calls"] == 1
