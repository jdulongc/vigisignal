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
        max_llm_calls_per_day: int = 30,
    ) -> None:
        self.repo = repo
        self.reference_stale_hours = reference_stale_hours
        self.max_llm_calls_per_day = max_llm_calls_per_day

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
            "llm_quota": {
                "calls_today": self.repo.get_llm_daily_calls(ref_now.strftime("%Y-%m-%d")),
                "max_per_day": self.max_llm_calls_per_day,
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

    def get_trends(self, now: datetime | None = None) -> dict[str, Any]:
        """Données légères pour l'onglet secondaire `Tendances` (14j empilé par file, matrice, EPSS)."""
        ref_now = now or datetime.now(timezone.utc)
        days = [(ref_now - timedelta(days=i)).strftime("%Y-%m-%d") for i in range(13, -1, -1)]
        day_set = set(days)
        signals = self.repo.list_signals_v3(limit=2000)

        daily_map: dict[str, dict[str, int]] = {
            d: {"confirmed_exploited": 0, "early_signal": 0, "context": 0} for d in days
        }
        prod_counter: Counter[str] = Counter()
        prod_early: Counter[str] = Counter()
        prod_conf: Counter[str] = Counter()
        matrix_pts: list[dict[str, Any]] = []
        epss_trajs: list[dict[str, Any]] = []

        for s in signals:
            day = str(s.get("first_published_at") or s.get("first_seen_at") or "")[:10]
            if day in day_set:
                daily_map[day][s["lane"]] = daily_map[day].get(s["lane"], 0) + 1
            pname = f"{s['product']['vendor']} / {s['product']['name']}"
            if s["product"]["vendor"] not in ("Inconnu", "Non identifié"):
                prod_counter[pname] += 1
                if s["lane"] == "early_signal":
                    prod_early[pname] += 1
                elif s["lane"] == "confirmed_exploited":
                    prod_conf[pname] += 1
            ev = s["status_refs"]["epss"]["value"]
            if s.get("cvss_score") is not None and ev is not None:
                matrix_pts.append(
                    {
                        "signal_key": s["signal_key"],
                        "cvss": float(s["cvss_score"]),
                        "epss": float(ev),
                        "lane": s["lane"],
                        "kev": s["status_refs"]["kev"]["state"] == "yes",
                        "product": s["product"]["name"],
                    }
                )
            series = s["status_refs"]["epss"]["series"] or []
            d7 = s["status_refs"]["epss"].get("delta_7d")
            if len(series) >= 2 and d7 is not None and d7 >= 0.01:
                epss_trajs.append(
                    {
                        "signal_key": s["signal_key"],
                        "epss": float(ev or 0.0),
                        "delta_7d": float(d7),
                        "lane": s["lane"],
                        "series": series,
                    }
                )

        matrix_pts.sort(key=lambda p: (0 if p["lane"] == "early_signal" else (1 if p["lane"] == "confirmed_exploited" else 2), -p["epss"]))
        epss_trajs.sort(key=lambda t: t["delta_7d"], reverse=True)

        daily_stacked = [
            {
                "date": d,
                "confirmed_exploited": daily_map[d]["confirmed_exploited"],
                "early_signal": daily_map[d]["early_signal"],
                "context": daily_map[d]["context"],
                "total": sum(daily_map[d].values()),
            }
            for d in days
        ]
        top_products = [
            {
                "name": name,
                "total": cnt,
                "early_signal": prod_early[name],
                "confirmed_exploited": prod_conf[name],
            }
            for name, cnt in prod_counter.most_common(12)
        ]
        return {
            "days": days,
            "daily_stacked": daily_stacked,
            "cvss_epss_matrix": matrix_pts[:160],
            "epss_trajectories": epss_trajs[:8],
            "top_products": top_products,
        }
