"""Observabilité, santé des sources avec impact concret, métriques rétrospectives & tendances v3."""

from __future__ import annotations

import statistics
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from app.collectors.registry import source_meta
from app.domain.decision import RULES_VERSION
from app.storage.v3_repository import V3Repository


def _parse_dt(raw: str | None) -> datetime | None:
    if not raw:
        return None
    s = str(raw).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


class MetricsService:
    """Calcule la santé des sources, les bandeaux dégradés, les métriques réelles et les tendances."""

    def __init__(
        self,
        repo: V3Repository,
        reference_stale_hours: int = 24,
        max_llm_calls_per_day: int = 250,
        max_llm_daily_cost_usd: float = 0.50,
        monthly_budget_usd: float = 2.00,
        active_model: str = "anthropic/claude-haiku-5.5",
        active_provider: str = "openrouter",
    ) -> None:
        self.repo = repo
        self.reference_stale_hours = reference_stale_hours
        self.max_llm_calls_per_day = max_llm_calls_per_day
        self.max_llm_daily_cost_usd = max_llm_daily_cost_usd
        self.monthly_budget_usd = monthly_budget_usd
        self.active_model = active_model
        self.active_provider = active_provider

    def get_health_report(self, now: datetime | None = None) -> dict[str, Any]:
        ref_now = now or datetime.now(timezone.utc)
        cutoff = ref_now - timedelta(hours=self.reference_stale_hours)
        sources = self.repo.list_sources()
        latest_health = self.repo.get_latest_source_health()
        last_ok_map = self.repo.get_last_success_map()
        cbs = self.repo.list_circuit_breakers()
        cooldowns = {c["host"]: c for c in self.repo.list_domain_cooldowns()}
        manifests = self.repo.list_run_manifests(limit=10)
        signals = self.repo.list_signals_v3(limit=2000)

        kev_unknown = sum(1 for s in signals if s["status_refs"]["kev"]["state"] == "unknown")
        cert_unknown = sum(1 for s in signals if s["status_refs"]["certfr"]["state"] == "unknown")
        nvd_unknown = sum(1 for s in signals if s["status_refs"]["nvd"]["state"] == "unknown")
        epss_missing = sum(1 for s in signals if s["status_refs"]["epss"]["state"] != "ok")

        source_rows: list[dict[str, Any]] = []
        banners: list[dict[str, str]] = []
        ref_seen_fresh: dict[str, bool] = {"kev": False, "nvd": False, "certfr": False, "epss": False}

        for s in sources:
            sid = s["source_id"]
            meta = source_meta(s)
            lh = latest_health.get(sid) or {}
            cb = cbs.get(sid) or {}
            last_ok_dt = _parse_dt(last_ok_map.get(sid))
            age_h = round((ref_now - last_ok_dt).total_seconds() / 3600.0, 1) if last_ok_dt else None
            is_stale = (last_ok_dt is None) or (last_ok_dt < cutoff)
            rf = meta.get("reference_feed")
            if rf and s.get("enabled", True) and not is_stale:
                ref_seen_fresh[rf] = True

            # Impact concret affiché dans l'écran Santé
            impact_note = ""
            if s.get("enabled", True):
                if lh.get("rate_limited"):
                    impact_note = "Quota 429 — valeurs précédentes conservées (datées)"
                elif cb.get("state") == "open":
                    impact_note = "Circuit ouvert — source temporairement suspendue"
                elif lh.get("status") == "degraded":
                    impact_note = "Volume en forte baisse (< 20 % moy. 7 j) ou erreurs de parsing"
                elif rf == "kev" and is_stale:
                    impact_note = f"KEV périmé → {kev_unknown} statut(s) en « ? inconnu »"
                elif rf == "certfr" and is_stale:
                    impact_note = f"CERT-FR périmé → {cert_unknown} statut(s) en « ? inconnu »"
                elif rf == "nvd" and is_stale:
                    impact_note = f"NVD en retard → {nvd_unknown} statut(s) en « ? inconnu »"
                elif rf == "epss" and is_stale:
                    impact_note = f"EPSS périmé → {epss_missing} CVE sans score à jour"

            source_rows.append(
                {
                    "source_id": sid,
                    "name": s["name"],
                    "category": s["category"],
                    "org": meta["org"],
                    "role": meta["role"],
                    "reliability": meta["reliability"],
                    "reference_feed": rf,
                    "enabled": bool(s.get("enabled", True)),
                    "status": lh.get("status") or "never",
                    "http_status": lh.get("http_status"),
                    "cached_304": bool(lh.get("cached_304")),
                    "rate_limited": bool(lh.get("rate_limited")),
                    "items_fetched": int(lh.get("items_fetched") or 0),
                    "avg_items_7d": lh.get("avg_items_7d"),
                    "parse_errors": int(lh.get("parse_errors") or 0),
                    "duration_ms": int(lh.get("duration_ms") or 0),
                    "error": lh.get("error"),
                    "last_success_at": last_ok_map.get(sid),
                    "freshness_hours": age_h,
                    "is_stale": is_stale,
                    "circuit_state": cb.get("state") or "closed",
                    "impact_note": impact_note,
                }
            )

        # Bandeaux globaux pour les sources de référence périmées
        labels = {
            "kev": ("CISA KEV", f"{kev_unknown} statuts KEV affichés en « ? inconnu »"),
            "nvd": ("NIST NVD", f"{nvd_unknown} statuts d'analyse NVD non fiables"),
            "certfr": ("CERT-FR", f"{cert_unknown} statuts CERT-FR affichés en « ? inconnu »"),
            "epss": ("FIRST EPSS", f"{epss_missing} CVE sans EPSS à jour (données datées ou non récupérées)"),
        }
        for rf, fresh in ref_seen_fresh.items():
            if not fresh:
                name, impact = labels[rf]
                banners.append({"feed": rf, "severity": "warning", "message": f"{name} en retard (> {self.reference_stale_hours} h) → {impact}"})

        # Mesures rétrospectives réelles de l'outil par version de règles (constat 5.1)
        rules_metrics = self._compute_tool_metrics(signals)
        last_manifest = manifests[0] if manifests else None

        return {
            "generated_at": ref_now.replace(microsecond=0).isoformat(),
            "rules_version": RULES_VERSION,
            "last_run": last_manifest,
            "banners": banners,
            "kev_catalog_size": self.repo.count_kev_catalog(),
            "latest_epss_date": self.repo.get_latest_epss_date(),
            "sources_summary": {
                "total": len(source_rows),
                "enabled": sum(1 for r in source_rows if r["enabled"]),
                "ok": sum(1 for r in source_rows if r["enabled"] and r["status"] == "ok"),
                "degraded": sum(1 for r in source_rows if r["enabled"] and r["status"] == "degraded"),
                "rate_limited": sum(1 for r in source_rows if r["enabled"] and r["rate_limited"]),
                "error": sum(1 for r in source_rows if r["enabled"] and r["status"] in ("error", "circuit_open")),
                "cached": sum(1 for r in source_rows if r["enabled"] and r["cached_304"]),
            },
            "sources": source_rows,
            "domain_cooldowns": list(cooldowns.values()),
            "tool_metrics_by_rules": rules_metrics,
            "recent_runs": manifests,
            "exec_summary": self.repo.get_latest_exec_summary(),
            "campaigns": self.repo.get_latest_ai_campaigns(),
            "weekly_rssi": self.repo.get_latest_weekly_rssi_brief(),
            "llm_quota": {
                "calls_today": self.repo.get_llm_daily_calls(ref_now.strftime("%Y-%m-%d")),
                "max_per_day": self.max_llm_calls_per_day,
                "cost_today_usd": round(self.repo.get_llm_daily_cost_usd(ref_now.strftime("%Y-%m-%d")), 6),
                "max_daily_cost_usd": float(self.max_llm_daily_cost_usd),
                "monthly_budget_usd": float(self.monthly_budget_usd),
                "active_model": self.active_model,
            },
        }

    def _compute_tool_metrics(self, active_signals: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Mesure honnête de l'outil (inclut les retards négatifs — constat 5.1)."""
        triage_map = self.repo.load_triage_map()
        relevant_n = sum(1 for t in triage_map.values() if t["state"] == "relevant")
        noise_n = sum(1 for t in triage_map.values() if t["state"] == "noise")
        noise_rate = round(noise_n / (relevant_n + noise_n), 3) if (relevant_n + noise_n) > 0 else None

        kev_map = self.repo.load_kev_catalog_map()
        with self.repo.db.session() as conn:
            snap_rows = conn.execute(
                """
                SELECT signal_key, rules_version, lane, captured_at
                FROM signal_snapshots_v3
                ORDER BY captured_at ASC
                """
            ).fetchall()

        versions = sorted({str(r["rules_version"]) for r in snap_rows}) or [RULES_VERSION]
        out: list[dict[str, Any]] = []
        for ver in versions:
            first_early: dict[str, datetime] = {}
            ever_early: set[str] = set()
            for r in snap_rows:
                if r["rules_version"] != ver:
                    continue
                if r["lane"] == "early_signal":
                    sk = str(r["signal_key"])
                    ever_early.add(sk)
                    dt = _parse_dt(r["captured_at"])
                    if dt and sk not in first_early:
                        first_early[sk] = dt

            leads_hours: list[float] = []
            kev_hits = 0
            kev_total = 0
            for cve, krow in kev_map.items():
                kdt = _parse_dt(krow.get("date_added"))
                if not kdt:
                    continue
                if cve in first_early:
                    # Inclut explicitement les valeurs négatives (détecté APRÈS entrée KEV)
                    leads_hours.append((kdt - first_early[cve]).total_seconds() / 3600.0)
                    kev_hits += 1
                    kev_total += 1
                elif any(s["signal_key"] == cve for s in active_signals):
                    kev_total += 1

            # Précision@20 : part des top 20 `early_signal` qui ont fini en KEV ou sont jugés `relevant`
            top_early = [s for s in active_signals if s["lane"] == "early_signal"][:20]
            pos = sum(
                1
                for s in top_early
                if s["status_refs"]["kev"]["state"] == "yes"
                or (triage_map.get(s["signal_key"]) or {}).get("state") == "relevant"
            )
            prec20 = round(pos / len(top_early), 3) if top_early else None
            recall_kev = round(kev_hits / kev_total, 3) if kev_total > 0 else None

            out.append(
                {
                    "rules_version": ver,
                    "early_signals_tracked": len(ever_early),
                    "kev_lead_samples": len(leads_hours),
                    "median_lead_before_kev_hours": round(statistics.median(leads_hours), 1) if leads_hours else None,
                    "precision_at_20": prec20,
                    "kev_recall": recall_kev,
                    "noise_rate": noise_rate,
                    "triaged_count": relevant_n + noise_n,
                }
            )
        return out

    _CWE_LABELS_FR: dict[str, str] = {
        "CWE-20": "Validation d'entrée",
        "CWE-22": "Traversée de répertoire",
        "CWE-77": "Injection de commande",
        "CWE-78": "Injection OS (RCE)",
        "CWE-79": "XSS",
        "CWE-89": "Injection SQL",
        "CWE-94": "Injection de code (RCE)",
        "CWE-119": "Débordement mémoire",
        "CWE-120": "Buffer overflow",
        "CWE-125": "Lecture hors bornes",
        "CWE-190": "Dépassement d'entier",
        "CWE-200": "Fuite d'information",
        "CWE-264": "Permissions / privilèges",
        "CWE-269": "Gestion de privilèges",
        "CWE-276": "Permissions par défaut",
        "CWE-284": "Contrôle d'accès",
        "CWE-287": "Authentification",
        "CWE-288": "Contournement auth",
        "CWE-295": "Validation certificat",
        "CWE-306": "Auth manquante",
        "CWE-352": "CSRF",
        "CWE-362": "Race condition",
        "CWE-400": "Déni de service (ressources)",
        "CWE-416": "Use-after-free",
        "CWE-434": "Upload dangereux",
        "CWE-476": "Déréférencement NULL",
        "CWE-502": "Désérialisation",
        "CWE-522": "Identifiants faibles",
        "CWE-601": "Redirection ouverte",
        "CWE-611": "XXE",
        "CWE-732": "Permissions incorrectes",
        "CWE-787": "Écriture hors bornes",
        "CWE-798": "Secrets codés en dur",
        "CWE-862": "Autorisation manquante",
        "CWE-863": "Autorisation incorrecte",
        "CWE-918": "SSRF",
        "CWE-1321": "Prototype pollution",
    }

    def _compute_lifecycle_transitions(self, active_signals: list[dict[str, Any]], ref_now: datetime) -> dict[str, Any]:
        """Détecte promotions inter-files, nouveaux PoC/KEV et réactivations depuis `signal_snapshots_v3`."""
        lane_rank = {"context": 0, "early_signal": 1, "confirmed_exploited": 2}
        prod_by_key = {
            s["signal_key"]: f"{s['product']['vendor']} / {s['product']['name']}"
            for s in active_signals
        }
        epss_by_key = {
            s["signal_key"]: s["status_refs"]["epss"].get("value")
            for s in active_signals
        }

        with self.repo.db.session() as conn:
            rows = conn.execute(
                """
                SELECT run_id, snapshot_date, signal_key, lane, kev_state, has_verified_poc, captured_at
                FROM signal_snapshots_v3
                ORDER BY captured_at ASC, id ASC
                """
            ).fetchall()

        distinct_runs = sorted({str(r["run_id"]) for r in rows})
        prev_by_sig: dict[str, dict[str, Any]] = {}
        seen_transitions: set[tuple[str, str, str]] = set()
        counts = {
            "context_to_early": 0,
            "early_to_confirmed": 0,
            "context_to_confirmed": 0,
            "new_poc": 0,
            "new_kev": 0,
            "reactivated": 0,
        }
        promotions: list[dict[str, Any]] = []
        cutoff_14d = (ref_now - timedelta(days=14)).strftime("%Y-%m-%d")

        for r in rows:
            sk = str(r["signal_key"])
            cur_lane = str(r["lane"])
            cur_kev = str(r["kev_state"])
            cur_poc = int(r["has_verified_poc"] or 0)
            sdate = str(r["snapshot_date"] or "")[:10]
            prev = prev_by_sig.get(sk)
            if prev is not None and sdate >= cutoff_14d:
                old_lane = prev["lane"]
                if lane_rank.get(cur_lane, 0) > lane_rank.get(old_lane, 0):
                    tkey = (sk, old_lane, cur_lane)
                    if tkey not in seen_transitions:
                        seen_transitions.add(tkey)
                        if old_lane == "context" and cur_lane == "early_signal":
                            counts["context_to_early"] += 1
                        elif old_lane == "early_signal" and cur_lane == "confirmed_exploited":
                            counts["early_to_confirmed"] += 1
                        elif old_lane == "context" and cur_lane == "confirmed_exploited":
                            counts["context_to_confirmed"] += 1
                        promotions.append(
                            {
                                "signal_key": sk,
                                "from_lane": old_lane,
                                "to_lane": cur_lane,
                                "date": sdate,
                                "product": prod_by_key.get(sk, "Inconnu / Non identifié"),
                                "epss": epss_by_key.get(sk),
                            }
                        )
                if prev["kev_state"] != "yes" and cur_kev == "yes":
                    counts["new_kev"] += 1
                if not prev["has_verified_poc"] and cur_poc:
                    counts["new_poc"] += 1
            prev_by_sig[sk] = {"lane": cur_lane, "kev_state": cur_kev, "has_verified_poc": cur_poc}

        promotions.sort(key=lambda x: (x["date"], lane_rank.get(x["to_lane"], 0)), reverse=True)

        # Réactivations : CVE publiée il y a > 30 j mais active / changée récemment (14 j)
        old_cutoff = ref_now - timedelta(days=30)
        recent_cutoff = ref_now - timedelta(days=14)
        reactivations: list[dict[str, Any]] = []
        for s in active_signals:
            pub_dt = _parse_dt(s.get("first_published_at"))
            last_dt = _parse_dt(s.get("last_seen_at"))
            if not pub_dt or pub_dt >= old_cutoff:
                continue
            changes = s.get("changes_since_last_run") or []
            hot_changes = [
                c.get("label") or c.get("type")
                for c in changes
                if c.get("type") in ("kev_added", "new_poc", "epss_jump", "lane_promoted", "advisory_modified")
            ]
            if hot_changes or (last_dt and last_dt >= recent_cutoff and s["lane"] != "context"):
                reactivations.append(
                    {
                        "signal_key": s["signal_key"],
                        "lane": s["lane"],
                        "published_at": str(s.get("first_published_at") or "")[:10],
                        "last_seen_at": str(s.get("last_seen_at") or "")[:10],
                        "age_days": (ref_now - pub_dt).days,
                        "product": f"{s['product']['vendor']} / {s['product']['name']}",
                        "reasons": hot_changes[:2] or ["activité récente hors contexte"],
                        "epss": s["status_refs"]["epss"].get("value"),
                    }
                )
        reactivations.sort(key=lambda x: (x["lane"] == "confirmed_exploited", x["lane"] == "early_signal", x["age_days"]), reverse=True)
        counts["reactivated"] = len(reactivations)

        return {
            "has_history": len(distinct_runs) >= 2,
            "runs_analyzed": len(distinct_runs),
            "counts": counts,
            "recent_promotions": promotions[:15],
            "reactivations": reactivations[:15],
        }

    def get_trends(self, now: datetime | None = None, window_days: int = 14) -> dict[str, Any]:
        """Données enrichies pour l'onglet `Tendances` (P1+P2+P3) :
        KPI & couverture, séries 90 j (publication vs activité), matrice 5×5 Exploitation×Impact,
        matrice CVSS×EPSS avec méta/quadrants, trajectoires EPSS sur axe temps réel (7 j / 30 j),
        top CWE, top produits & éditeurs aval, heatmap 14 j et cycle de vie (promotions/réactivations).
        """
        ref_now = now or datetime.now(timezone.utc)
        win = max(7, min(90, int(window_days or 14)))
        days_90 = [(ref_now - timedelta(days=i)).strftime("%Y-%m-%d") for i in range(89, -1, -1)]
        days_90_set = set(days_90)
        days_14 = days_90[-14:]
        days_14_idx = {d: i for i, d in enumerate(days_14)}
        days_win = days_90[-win:]
        days_win_set = set(days_win)

        d_7_cut = (ref_now - timedelta(days=7)).strftime("%Y-%m-%d")
        d_14_cut = (ref_now - timedelta(days=14)).strftime("%Y-%m-%d")
        d_30_cut = (ref_now - timedelta(days=30)).strftime("%Y-%m-%d")
        d_60_cut = (ref_now - timedelta(days=60)).strftime("%Y-%m-%d")
        due_soon_cut = (ref_now + timedelta(days=14)).strftime("%Y-%m-%d")

        signals = self.repo.list_signals_v3(limit=2000)
        kev_map = self.repo.load_kev_catalog_map()

        lanes_cnt = {"confirmed_exploited": 0, "early_signal": 0, "context": 0}
        expl_levels = ["confirmed", "likely", "poc", "none", "unknown"]
        impact_levels = ["critical", "high", "medium", "low", "unknown"]
        by_expl: dict[str, int] = {k: 0 for k in expl_levels}
        by_imp: dict[str, int] = {k: 0 for k in impact_levels}

        ei_cells: dict[str, dict[str, dict[str, int]]] = {
            e: {
                imp: {"count": 0, "kev": 0, "early_signal": 0, "confirmed_exploited": 0, "context": 0}
                for imp in impact_levels
            }
            for e in expl_levels
        }

        pub_90: dict[str, dict[str, int]] = {
            d: {"confirmed_exploited": 0, "early_signal": 0, "context": 0} for d in days_90
        }
        act_90: dict[str, dict[str, int]] = {
            d: {"confirmed_exploited": 0, "early_signal": 0, "context": 0} for d in days_90
        }

        prod_stats: dict[str, dict[str, Any]] = {}
        down_stats: dict[str, dict[str, Any]] = {}
        prod_heat: dict[str, list[int]] = defaultdict(lambda: [0] * 14)
        down_heat: dict[str, list[int]] = defaultdict(lambda: [0] * 14)
        cwe_stats: dict[str, dict[str, Any]] = {}

        matrix_pts: list[dict[str, Any]] = []
        quadrants = {"critical_priority": 0, "stealth_exploit": 0, "severe_watch": 0, "contained": 0}
        epss_trajs_7d: list[dict[str, Any]] = []
        epss_trajs_30d: list[dict[str, Any]] = []

        kev_count = 0
        kev_ransomware_count = 0
        kev_due_soon_count = 0
        unidentified_count = 0
        with_cvss = 0
        with_epss = 0
        with_both = 0
        missing_cvss = 0
        missing_epss = 0
        missing_both = 0
        kev_unknown = 0
        certfr_unknown = 0
        nvd_unknown = 0

        recent_7_pub = prev_7_pub = 0
        recent_7_act = prev_7_act = 0
        recent_14_pub = prev_14_pub = 0
        recent_30_pub = prev_30_pub = 0

        for s in signals:
            lane = s["lane"]
            lanes_cnt[lane] = lanes_cnt.get(lane, 0) + 1

            ex_lvl = s["exploitation"]["level"] if s["exploitation"]["level"] in by_expl else "unknown"
            im_lvl = s["impact"]["level"] if s["impact"]["level"] in by_imp else "unknown"
            by_expl[ex_lvl] += 1
            by_imp[im_lvl] += 1

            sk = s["signal_key"]
            cve_id = s.get("cve_id") or (sk if sk.startswith("CVE-") else None)
            krow = kev_map.get(cve_id) if cve_id else None
            is_kev = s["status_refs"]["kev"]["state"] == "yes"
            is_ransomware = bool(krow and int(krow.get("known_ransomware") or 0) == 1)
            if is_kev:
                kev_count += 1
                if is_ransomware:
                    kev_ransomware_count += 1
                due = (krow or {}).get("due_date") if krow else None
                if due and str(due)[:10] <= due_soon_cut:
                    kev_due_soon_count += 1

            if s["status_refs"]["kev"]["state"] == "unknown":
                kev_unknown += 1
            if s["status_refs"]["certfr"]["state"] == "unknown":
                certfr_unknown += 1
            if s["status_refs"]["nvd"]["state"] == "unknown":
                nvd_unknown += 1

            cell = ei_cells[ex_lvl][im_lvl]
            cell["count"] += 1
            cell[lane] = cell.get(lane, 0) + 1
            if is_kev:
                cell["kev"] += 1

            pub_day = str(s.get("first_published_at") or s.get("first_seen_at") or "")[:10]
            act_day = str(s.get("last_seen_at") or s.get("first_seen_at") or "")[:10]
            if pub_day in days_90_set:
                pub_90[pub_day][lane] = pub_90[pub_day].get(lane, 0) + 1
            if act_day in days_90_set:
                act_90[act_day][lane] = act_90[act_day].get(lane, 0) + 1

            if pub_day:
                if pub_day >= d_7_cut:
                    recent_7_pub += 1
                elif pub_day >= d_14_cut:
                    prev_7_pub += 1
                if pub_day >= d_14_cut:
                    recent_14_pub += 1
                elif pub_day >= (ref_now - timedelta(days=28)).strftime("%Y-%m-%d"):
                    prev_14_pub += 1
                if pub_day >= d_30_cut:
                    recent_30_pub += 1
                elif pub_day >= d_60_cut:
                    prev_30_pub += 1
            if act_day:
                if act_day >= d_7_cut:
                    recent_7_act += 1
                elif act_day >= d_14_cut:
                    prev_7_act += 1

            vendor = s["product"]["vendor"] or "Inconnu"
            prod_name = s["product"]["name"] or "Non identifié"
            is_unidentified = vendor in ("Inconnu", "Non identifié") or prod_name in ("Inconnu", "Non identifié")
            if is_unidentified:
                unidentified_count += 1
            else:
                pname = f"{vendor} / {prod_name}"
                ps = prod_stats.setdefault(
                    pname,
                    {
                        "name": pname,
                        "vendor": vendor,
                        "product": prod_name,
                        "total": 0,
                        "early_signal": 0,
                        "confirmed_exploited": 0,
                        "context": 0,
                        "critical": 0,
                        "ransomware": 0,
                        "recent_7d": 0,
                        "prev_7d": 0,
                    },
                )
                ps["total"] += 1
                ps[lane] += 1
                if im_lvl == "critical":
                    ps["critical"] += 1
                if is_ransomware:
                    ps["ransomware"] += 1
                if act_day >= d_7_cut:
                    ps["recent_7d"] += 1
                elif act_day >= d_14_cut:
                    ps["prev_7d"] += 1
                if act_day in days_14_idx:
                    prod_heat[pname][days_14_idx[act_day]] += 1

            for dv in (s["product"].get("downstream_vendors") or []):
                dv_name = str(dv or "").strip()
                if not dv_name or dv_name in ("Inconnu", "Non identifié"):
                    continue
                ds = down_stats.setdefault(
                    dv_name,
                    {
                        "name": dv_name,
                        "total": 0,
                        "early_signal": 0,
                        "confirmed_exploited": 0,
                        "context": 0,
                        "critical": 0,
                        "recent_7d": 0,
                        "prev_7d": 0,
                    },
                )
                ds["total"] += 1
                ds[lane] += 1
                if im_lvl == "critical":
                    ds["critical"] += 1
                if act_day >= d_7_cut:
                    ds["recent_7d"] += 1
                elif act_day >= d_14_cut:
                    ds["prev_7d"] += 1
                if act_day in days_14_idx:
                    down_heat[dv_name][days_14_idx[act_day]] += 1

            for raw_cwe in set(s.get("cwes") or []):
                cwe = str(raw_cwe).strip().upper()
                if not cwe.startswith("CWE-"):
                    continue
                cs = cwe_stats.setdefault(
                    cwe,
                    {
                        "cwe": cwe,
                        "label": self._CWE_LABELS_FR.get(cwe, cwe),
                        "total": 0,
                        "early_signal": 0,
                        "confirmed_exploited": 0,
                        "context": 0,
                        "critical_high": 0,
                    },
                )
                cs["total"] += 1
                cs[lane] += 1
                if im_lvl in ("critical", "high"):
                    cs["critical_high"] += 1

            cvss_val = s.get("cvss_score")
            epss_val = s["status_refs"]["epss"]["value"]
            has_cvss = cvss_val is not None
            has_epss = epss_val is not None
            if has_cvss:
                with_cvss += 1
            else:
                missing_cvss += 1
            if has_epss:
                with_epss += 1
            else:
                missing_epss += 1
            if not has_cvss and not has_epss:
                missing_both += 1

            if has_cvss and has_epss:
                with_both += 1
                cv_f = float(cvss_val)
                ep_f = float(epss_val)
                if cv_f >= 7.0 and ep_f >= 0.15:
                    quadrants["critical_priority"] += 1
                elif cv_f < 7.0 and ep_f >= 0.15:
                    quadrants["stealth_exploit"] += 1
                elif cv_f >= 7.0 and ep_f < 0.15:
                    quadrants["severe_watch"] += 1
                else:
                    quadrants["contained"] += 1
                matrix_pts.append(
                    {
                        "signal_key": sk,
                        "cvss": cv_f,
                        "epss": ep_f,
                        "delta_7d": float(s["status_refs"]["epss"].get("delta_7d") or 0.0),
                        "lane": lane,
                        "kev": is_kev,
                        "ransomware": is_ransomware,
                        "product": prod_name,
                        "impact": im_lvl,
                        "exploitation": ex_lvl,
                    }
                )

            raw_series = s["status_refs"]["epss"]["series"] or []
            norm_series = sorted(
                [
                    {"date": str(pt.get("date") or "")[:10], "epss": float(pt.get("epss") or 0.0)}
                    for pt in raw_series
                    if isinstance(pt, dict) and pt.get("date")
                ],
                key=lambda pt: pt["date"],
            )
            d7 = s["status_refs"]["epss"].get("delta_7d")
            d30 = s["status_refs"]["epss"].get("delta_30d")
            if len(norm_series) >= 2 and d7 is not None and float(d7) >= 0.01:
                epss_trajs_7d.append(
                    {
                        "signal_key": sk,
                        "epss": float(epss_val or 0.0),
                        "delta_7d": float(d7),
                        "delta_30d": float(d30) if d30 is not None else None,
                        "lane": lane,
                        "series": norm_series,
                    }
                )
            if len(norm_series) >= 2 and d30 is not None and float(d30) >= 0.01:
                epss_trajs_30d.append(
                    {
                        "signal_key": sk,
                        "epss": float(epss_val or 0.0),
                        "delta_7d": float(d7) if d7 is not None else None,
                        "delta_30d": float(d30),
                        "lane": lane,
                        "series": norm_series,
                    }
                )

        def _delta_pct(cur: int, prev: int) -> float | None:
            if prev <= 0:
                return None if cur <= 0 else 100.0
            return round(((cur - prev) / prev) * 100.0, 1)

        def _trend_dir(recent: int, prev: int) -> str:
            if recent > prev:
                return "up"
            if recent < prev:
                return "down"
            return "flat"

        matrix_pts.sort(
            key=lambda p: (
                0 if p["lane"] == "early_signal" else (1 if p["lane"] == "confirmed_exploited" else 2),
                -p["epss"],
                -p["cvss"],
            )
        )
        max_matrix_pts = 250
        displayed_matrix = matrix_pts[:max_matrix_pts]

        epss_trajs_7d.sort(key=lambda t: t["delta_7d"], reverse=True)
        epss_trajs_30d.sort(key=lambda t: t["delta_30d"], reverse=True)
        top_trajs_7d = epss_trajs_7d[:8]
        top_trajs_30d = epss_trajs_30d[:8]

        series_90d = [
            {
                "date": d,
                "published": {
                    "confirmed_exploited": pub_90[d]["confirmed_exploited"],
                    "early_signal": pub_90[d]["early_signal"],
                    "context": pub_90[d]["context"],
                    "total": sum(pub_90[d].values()),
                },
                "activity": {
                    "confirmed_exploited": act_90[d]["confirmed_exploited"],
                    "early_signal": act_90[d]["early_signal"],
                    "context": act_90[d]["context"],
                    "total": sum(act_90[d].values()),
                },
            }
            for d in days_90
        ]

        daily_stacked = [
            {
                "date": row["date"],
                **row["published"],
            }
            for row in series_90d
            if row["date"] in days_win_set
        ]

        top_products = sorted(
            [
                {**p, "trend_7d": _trend_dir(p["recent_7d"], p["prev_7d"])}
                for p in prod_stats.values()
            ],
            key=lambda p: (p["total"], p["confirmed_exploited"], p["early_signal"]),
            reverse=True,
        )[:15]

        top_downstream = sorted(
            [
                {**p, "trend_7d": _trend_dir(p["recent_7d"], p["prev_7d"])}
                for p in down_stats.values()
            ],
            key=lambda p: (p["total"], p["confirmed_exploited"], p["early_signal"]),
            reverse=True,
        )[:15]

        top_cwe = sorted(
            cwe_stats.values(),
            key=lambda c: (c["total"], c["critical_high"]),
            reverse=True,
        )[:12]

        heat_root_rows = [
            {"name": p["name"], "counts": prod_heat[p["name"]], "total": sum(prod_heat[p["name"]])}
            for p in top_products[:10]
        ]
        heat_down_rows = [
            {"name": p["name"], "counts": down_heat[p["name"]], "total": sum(down_heat[p["name"]])}
            for p in top_downstream[:10]
        ]

        max_ei_cell = max(
            (ei_cells[e][imp]["count"] for e in expl_levels for imp in impact_levels),
            default=0,
        )

        lifecycle = self._compute_lifecycle_transitions(signals, ref_now)

        return {
            "default_window": win,
            "days": days_win,
            "daily_stacked": daily_stacked,
            "series_90d": series_90d,
            "kpis": {
                "total_active": len(signals),
                "lanes": lanes_cnt,
                "by_exploitation": by_expl,
                "by_impact": by_imp,
                "kev_count": kev_count,
                "kev_ransomware_count": kev_ransomware_count,
                "kev_due_soon_count": kev_due_soon_count,
                "period_compare": {
                    "7_pub": {"current": recent_7_pub, "previous": prev_7_pub, "delta_pct": _delta_pct(recent_7_pub, prev_7_pub)},
                    "7_act": {"current": recent_7_act, "previous": prev_7_act, "delta_pct": _delta_pct(recent_7_act, prev_7_act)},
                    "14_pub": {"current": recent_14_pub, "previous": prev_14_pub, "delta_pct": _delta_pct(recent_14_pub, prev_14_pub)},
                    "30_pub": {"current": recent_30_pub, "previous": prev_30_pub, "delta_pct": _delta_pct(recent_30_pub, prev_30_pub)},
                },
                "coverage": {
                    "with_cvss": with_cvss,
                    "without_cvss": missing_cvss,
                    "with_epss": with_epss,
                    "without_epss": missing_epss,
                    "with_product": len(signals) - unidentified_count,
                    "unidentified_product": unidentified_count,
                    "kev_unknown": kev_unknown,
                    "certfr_unknown": certfr_unknown,
                    "nvd_unknown": nvd_unknown,
                },
            },
            "exploitation_impact_matrix": {
                "expl_levels": expl_levels,
                "impact_levels": impact_levels,
                "cells": ei_cells,
                "max_cell": max_ei_cell,
            },
            "cvss_epss_matrix": displayed_matrix,
            "cvss_epss_meta": {
                "total_signals": len(signals),
                "with_both": with_both,
                "displayed": len(displayed_matrix),
                "truncated": max(0, with_both - len(displayed_matrix)),
                "missing_cvss": missing_cvss,
                "missing_epss": missing_epss,
                "missing_both": missing_both,
                "quadrants": quadrants,
            },
            "epss_trajectories": top_trajs_7d,
            "epss_trajectories_7d": top_trajs_7d,
            "epss_trajectories_30d": top_trajs_30d,
            "top_cwe": top_cwe,
            "top_products": top_products,
            "top_downstream": top_downstream,
            "unidentified_product_count": unidentified_count,
            "heatmap_14d": {
                "days": days_14,
                "root": heat_root_rows,
                "downstream": heat_down_rows,
            },
            "lifecycle": lifecycle,
        }

    def get_finops_report(self, now: datetime | None = None, days: int = 30) -> dict[str, Any]:
        """Agrège les dépenses IA, tokens, efficacité du cache, solde OpenRouter et garde-fous FinOps."""
        ref_now = now or datetime.now(timezone.utc)
        today_str = ref_now.strftime("%Y-%m-%d")
        win = max(7, min(90, int(days)))
        since_win = (ref_now - timedelta(days=win - 1)).strftime("%Y-%m-%d")
        since_7 = (ref_now - timedelta(days=6)).strftime("%Y-%m-%d")

        logs = self.repo.list_llm_call_logs(since_date=since_win, limit=10000)
        all_time = self.repo.get_llm_all_time_totals()
        cache_totals = self.repo.get_llm_cache_totals()
        account_snap = self.repo.get_latest_llm_account_snapshot()
        recent_runs = self.repo.list_llm_run_finops(limit=20)
        recent_calls = self.repo.list_recent_llm_calls(limit=50)

        def _agg(rows: list[dict[str, Any]]) -> dict[str, Any]:
            calls = len(rows)
            ok = sum(1 for r in rows if r.get("status") == "ok")
            err = calls - ok
            pt = sum(int(r.get("prompt_tokens") or 0) for r in rows)
            ct = sum(int(r.get("completion_tokens") or 0) for r in rows)
            cat = sum(int(r.get("cached_tokens") or 0) for r in rows)
            tt = sum(int(r.get("total_tokens") or 0) for r in rows)
            cost = sum(float(r.get("cost_usd") or 0.0) for r in rows)
            lats = [int(r.get("latency_ms") or 0) for r in rows if int(r.get("latency_ms") or 0) > 0]
            return {
                "calls": calls,
                "ok_calls": ok,
                "error_calls": err,
                "prompt_tokens": pt,
                "completion_tokens": ct,
                "cached_tokens": cat,
                "total_tokens": tt,
                "cost_usd": round(cost, 6),
                "avg_cost_per_call_usd": round(cost / calls, 6) if calls > 0 else 0.0,
                "avg_latency_ms": int(round(sum(lats) / len(lats))) if lats else 0,
            }

        today_rows = [r for r in logs if str(r.get("usage_date") or "")[:10] == today_str]
        d7_rows = [r for r in logs if str(r.get("usage_date") or "")[:10] >= since_7]
        today_agg = _agg(today_rows)
        d7_agg = _agg(d7_rows)
        win_agg = _agg(logs)

        # Projection mensuelle basée sur la moyenne active (7 derniers jours, sinon fenêtre)
        active_days_7 = len({str(r.get("usage_date") or "")[:10] for r in d7_rows})
        if d7_agg["cost_usd"] > 0 and active_days_7 > 0:
            projected_monthly = round((d7_agg["cost_usd"] / max(1, active_days_7)) * 30.0, 4)
        else:
            active_days_w = len({str(r.get("usage_date") or "")[:10] for r in logs})
            projected_monthly = (
                round((win_agg["cost_usd"] / max(1, active_days_w)) * 30.0, 4) if active_days_w > 0 else 0.0
            )

        # Série journalière sur `win` jours (pour graphe SVG Coût / Tokens / Appels)
        day_buckets: dict[str, dict[str, Any]] = {}
        for i in range(win - 1, -1, -1):
            d = (ref_now - timedelta(days=i)).strftime("%Y-%m-%d")
            day_buckets[d] = {
                "date": d,
                "calls": 0,
                "ok_calls": 0,
                "error_calls": 0,
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "cached_tokens": 0,
                "total_tokens": 0,
                "cost_usd": 0.0,
            }
        for r in logs:
            d = str(r.get("usage_date") or "")[:10]
            if d in day_buckets:
                b = day_buckets[d]
                b["calls"] += 1
                if r.get("status") == "ok":
                    b["ok_calls"] += 1
                else:
                    b["error_calls"] += 1
                b["prompt_tokens"] += int(r.get("prompt_tokens") or 0)
                b["completion_tokens"] += int(r.get("completion_tokens") or 0)
                b["cached_tokens"] += int(r.get("cached_tokens") or 0)
                b["total_tokens"] += int(r.get("total_tokens") or 0)
                b["cost_usd"] += float(r.get("cost_usd") or 0.0)
        daily_series = [{**b, "cost_usd": round(b["cost_usd"], 6)} for b in day_buckets.values()]

        # Répartition par brique IA et par modèle
        task_map: dict[str, dict[str, Any]] = defaultdict(lambda: {"task_type": "", "calls": 0, "ok_calls": 0, "total_tokens": 0, "cost_usd": 0.0, "lat_sum": 0, "lat_n": 0})
        model_map: dict[str, dict[str, Any]] = defaultdict(lambda: {"model": "", "calls": 0, "ok_calls": 0, "total_tokens": 0, "cost_usd": 0.0, "lat_sum": 0, "lat_n": 0})
        for r in logs:
            tk = str(r.get("task_type") or "unknown")
            t = task_map[tk]
            t["task_type"] = tk
            t["calls"] += 1
            if r.get("status") == "ok":
                t["ok_calls"] += 1
            t["total_tokens"] += int(r.get("total_tokens") or 0)
            t["cost_usd"] += float(r.get("cost_usd") or 0.0)
            lm = int(r.get("latency_ms") or 0)
            if lm > 0:
                t["lat_sum"] += lm
                t["lat_n"] += 1

            mk = str(r.get("model_used") or r.get("model_requested") or "unknown")
            m = model_map[mk]
            m["model"] = mk
            m["calls"] += 1
            if r.get("status") == "ok":
                m["ok_calls"] += 1
            m["total_tokens"] += int(r.get("total_tokens") or 0)
            m["cost_usd"] += float(r.get("cost_usd") or 0.0)
            if lm > 0:
                m["lat_sum"] += lm
                m["lat_n"] += 1

        by_task = sorted(
            [
                {
                    "task_type": t["task_type"],
                    "calls": t["calls"],
                    "ok_calls": t["ok_calls"],
                    "total_tokens": t["total_tokens"],
                    "cost_usd": round(t["cost_usd"], 6),
                    "avg_latency_ms": int(round(t["lat_sum"] / t["lat_n"])) if t["lat_n"] else 0,
                }
                for t in task_map.values()
            ],
            key=lambda x: (x["cost_usd"], x["calls"]),
            reverse=True,
        )
        by_model = sorted(
            [
                {
                    "model": m["model"],
                    "calls": m["calls"],
                    "ok_calls": m["ok_calls"],
                    "total_tokens": m["total_tokens"],
                    "cost_usd": round(m["cost_usd"], 6),
                    "avg_latency_ms": int(round(m["lat_sum"] / m["lat_n"])) if m["lat_n"] else 0,
                }
                for m in model_map.values()
            ],
            key=lambda x: (x["cost_usd"], x["calls"]),
            reverse=True,
        )

        tot_made = int(cache_totals.get("calls_made") or 0)
        tot_hits = int(cache_totals.get("cache_hits") or 0)
        cache_rate = round((tot_hits / (tot_made + tot_hits)) * 100.0, 1) if (tot_made + tot_hits) > 0 else 0.0

        daily_calls_used = self.repo.get_llm_daily_calls(today_str)
        daily_cost_used = today_agg["cost_usd"]
        daily_cost_cap = float(self.max_llm_daily_cost_usd)
        monthly_budget = float(self.monthly_budget_usd)

        return {
            "generated_at": ref_now.replace(microsecond=0).isoformat(),
            "window_days": win,
            "account_snapshot": account_snap,
            "totals": {
                "today": today_agg,
                "days_7": d7_agg,
                "window": win_agg,
                "all_time": {
                    "calls": int(all_time.get("calls") or 0),
                    "ok_calls": int(all_time.get("ok_calls") or 0),
                    "error_calls": int(all_time.get("error_calls") or 0),
                    "prompt_tokens": int(all_time.get("prompt_tokens") or 0),
                    "completion_tokens": int(all_time.get("completion_tokens") or 0),
                    "cached_tokens": int(all_time.get("cached_tokens") or 0),
                    "total_tokens": int(all_time.get("total_tokens") or 0),
                    "cost_usd": round(float(all_time.get("cost_usd") or 0.0), 6),
                    "avg_latency_ms": int(round(float(all_time.get("avg_latency_ms") or 0.0))),
                },
                "projected_monthly_usd": projected_monthly,
                "cache_efficiency": {
                    "calls_made": tot_made,
                    "cache_hits": tot_hits,
                    "hit_rate_pct": cache_rate,
                    "estimated_saved_usd": round(float(cache_totals.get("estimated_saved_usd") or 0.0), 6),
                },
            },
            "daily_series": daily_series,
            "by_task": by_task,
            "by_model": by_model,
            "recent_runs": recent_runs,
            "recent_calls": recent_calls,
            "guardrails": {
                "active_provider": self.active_provider,
                "active_model": self.active_model,
                "calls_today": daily_calls_used,
                "max_calls_per_day": int(self.max_llm_calls_per_day),
                "cost_today_usd": daily_cost_used,
                "max_daily_cost_usd": daily_cost_cap,
                "monthly_budget_usd": monthly_budget,
                "daily_cost_pct": round((daily_cost_used / daily_cost_cap) * 100.0, 1) if daily_cost_cap > 0 else 0.0,
                "monthly_proj_pct": round((projected_monthly / monthly_budget) * 100.0, 1) if monthly_budget > 0 else 0.0,
                "daily_breaker_triggered": (
                    daily_calls_used >= int(self.max_llm_calls_per_day)
                    or (daily_cost_cap > 0 and daily_cost_used >= daily_cost_cap)
                ),
            },
        }

