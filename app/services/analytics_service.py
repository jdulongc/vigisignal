"""Services analytiques : heatmaps 14j, 6 dimensions, matrice CVSS×EPSS, multi-courbes EPSS, deltas & délais d'avance."""

from __future__ import annotations

import statistics
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from app.storage.repositories import Repository


def _parse_dt(raw: str | None) -> datetime | None:
    if not raw:
        return None
    s = raw.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


class AnalyticsService:
    """Calcule les données analytiques, deltas inter-collectes et délais d'avance entre autorités."""

    def __init__(self, repo: Repository) -> None:
        self.repo = repo

    def get_overview(self) -> dict[str, Any]:
        signals = self.repo.list_signals(limit=2000)
        sources = self.repo.list_sources()
        latest_runs = self.repo.get_latest_source_runs()
        cbs = self.repo.list_circuit_breakers()

        levels = {"Imminent": 0, "Émergent": 0, "Surveillance": 0, "Faible": 0}
        pre_kev = pre_certfr = pre_cve = pre_nvd = reactivated = decayed = 0
        scores: list[int] = []
        for s in signals:
            levels[s["level"]] = levels.get(s["level"], 0) + 1
            scores.append(int(s["score"]))
            if s["is_pre_kev"] and s["level"] in ("Imminent", "Émergent"):
                pre_kev += 1
            if s["is_pre_certfr"] and s["level"] in ("Imminent", "Émergent"):
                pre_certfr += 1
            if s["is_pre_cve"]:
                pre_cve += 1
            if s["is_pre_nvd"] and s["level"] in ("Imminent", "Émergent"):
                pre_nvd += 1
            if s["reactivated_legacy"]:
                reactivated += 1
            if s["age_decay_applied"]:
                decayed += 1

        enabled_sources = [s for s in sources if s["enabled"]]
        ok_sources = sum(
            1
            for s in enabled_sources
            if (latest_runs.get(s["source_id"]) or {}).get("status") in ("ok", "cached")
        )
        cached_sources = sum(
            1
            for s in enabled_sources
            if (latest_runs.get(s["source_id"]) or {}).get("cached_304")
        )
        open_cb = sum(1 for cb in cbs.values() if cb.get("state") == "open")
        deltas = self.get_deltas()
        lead_times = self.get_lead_times()

        return {
            "total_signals": len(signals),
            "avg_score": round(sum(scores) / len(scores), 1) if scores else 0.0,
            "levels": levels,
            "pre_kev_priority": pre_kev,
            "pre_certfr_priority": pre_certfr,
            "pre_nvd_priority": pre_nvd,
            "pre_cve_count": pre_cve,
            "reactivated_legacy": reactivated,
            "age_decayed_count": decayed,
            "sources_total": len(sources),
            "sources_enabled": len(enabled_sources),
            "sources_ok": ok_sources,
            "sources_cached_304": cached_sources,
            "circuit_breakers_open": open_cb,
            "last_run_id": self.repo.get_meta("last_run_id"),
            "last_run_at": self.repo.get_meta("last_run_at"),
            "last_run_duration_ms": int(self.repo.get_meta("last_run_duration_ms") or "0"),
            "delta_new_count": deltas["summary"]["new_count"],
            "delta_promoted_count": deltas["summary"]["promoted_count"],
            "median_lead_before_certfr_hours": lead_times["summary"].get("median_lead_before_certfr_hours"),
            "median_lead_before_kev_hours": lead_times["summary"].get("median_lead_before_kev_hours"),
        }

    def get_analytics(self, mode: str = "root") -> dict[str, Any]:
        """Produit toutes les visualisations (heatmaps, évolution 14j, matrice CVSS×EPSS, EPSS 15j)."""
        signals = self.repo.list_signals(limit=2000)
        now = datetime.now(timezone.utc)
        days = [(now - timedelta(days=i)).strftime("%Y-%m-%d") for i in range(13, -1, -1)]
        day_index = {d: i for i, d in enumerate(days)}

        # Évolution journalière 14j empilée par niveau
        daily_stacked = [
            {"date": d, "Imminent": 0, "Émergent": 0, "Surveillance": 0, "Faible": 0, "total": 0}
            for d in days
        ]
        # Comptage pour top entités (composant racine ou éditeur aval)
        entity_counts: dict[str, int] = defaultdict(int)
        entity_signals: dict[str, list[dict[str, Any]]] = defaultdict(list)

        for s in signals:
            ref_dt = _parse_dt(s.get("first_published_at")) or _parse_dt(s.get("last_seen_at"))
            if ref_dt:
                dk = ref_dt.strftime("%Y-%m-%d")
                if dk in day_index:
                    slot = daily_stacked[day_index[dk]]
                    slot[s["level"]] = slot.get(s["level"], 0) + 1
                    slot["total"] += 1

            if mode == "downstream":
                ents = s.get("downstream_vendors") or []
            else:
                name = s.get("root_product") or s.get("root_vendor") or "Inconnu"
                ents = [name] if name and name not in ("Inconnu", "Non identifié") else []

            for ent in ents:
                entity_counts[ent] += max(1, 2 if s["level"] in ("Imminent", "Émergent") else 1)
                entity_signals[ent].append(s)

        top_entities = [k for k, _ in sorted(entity_counts.items(), key=lambda p: p[1], reverse=True)[:12]]

        # Heatmap Entités × 14 jours
        heatmap_14d: list[dict[str, Any]] = []
        for ent in top_entities:
            counts = [0] * len(days)
            max_scores = [0] * len(days)
            for s in entity_signals[ent]:
                ref_dt = _parse_dt(s.get("first_published_at")) or _parse_dt(s.get("last_seen_at"))
                if ref_dt:
                    dk = ref_dt.strftime("%Y-%m-%d")
                    if dk in day_index:
                        idx = day_index[dk]
                        counts[idx] += 1
                        max_scores[idx] = max(max_scores[idx], int(s["score"]))
            heatmap_14d.append({"name": ent, "counts": counts, "max_scores": max_scores, "total": sum(counts)})

        # Heatmap Entités × 6 dimensions de risque (moyennes normalisées 0..1)
        dim_specs = [
            ("epss", "EPSS / Δ7j", 24.0),
            ("lead_time", "Avance pré-NVD", 16.0),
            ("pre_cve", "Pré-CVE", 12.0),
            ("convergence", "Convergence", 18.0),
            ("weaponization", "Armement / SSVC", 20.0),
            ("surface_cwe", "Surface / CWE", 14.0),
        ]
        heatmap_6d: list[dict[str, Any]] = []
        for ent in top_entities:
            sigs = entity_signals[ent]
            dims: list[float] = []
            for key, _, max_val in dim_specs:
                vals = [float((s.get("score_breakdown") or {}).get(key, 0.0)) for s in sigs]
                avg = (sum(vals) / len(vals)) if vals else 0.0
                dims.append(round(min(1.0, avg / max_val), 3))
            heatmap_6d.append(
                {
                    "name": ent,
                    "values": dims,
                    "signal_count": len(sigs),
                    "avg_score": round(sum(s["score"] for s in sigs) / len(sigs), 1) if sigs else 0.0,
                }
            )

        # Matrice 4 quadrants CVSS × EPSS
        matrix_points: list[dict[str, Any]] = []
        for s in signals:
            if s.get("cvss_score") is None and s.get("epss_score") is None:
                continue
            cvss = float(s.get("cvss_score") or 0.0)
            epss = float(s.get("epss_score") or 0.0)
            if cvss >= 7.0 and epss >= 0.15:
                quad = "Priorité critique"
            elif cvss < 7.0 and epss >= 0.15:
                quad = "Exploitabilité furtive"
            elif cvss >= 7.0 and epss < 0.15:
                quad = "À surveiller (sévère)"
            else:
                quad = "Risque contenu"
            matrix_points.append(
                {
                    "signal_key": s["signal_key"],
                    "title": s["title"][:90],
                    "root_product": s.get("root_product") or s.get("root_vendor"),
                    "cvss": round(cvss, 1),
                    "epss": round(epss, 4),
                    "delta_7d": round(float(s.get("epss_delta_7d") or 0.0), 4),
                    "score": s["score"],
                    "level": s["level"],
                    "in_kev": s["in_kev"],
                    "quadrant": quad,
                }
            )
        matrix_points.sort(key=lambda p: p["score"], reverse=True)

        # Multi-courbes EPSS 15 jours (top 8 trajectoires les plus dynamiques)
        epss_candidates = [
            s for s in signals if len(s.get("epss_series") or []) >= 2
        ]
        epss_candidates.sort(
            key=lambda s: (abs(float(s.get("epss_delta_7d") or 0.0)), float(s.get("epss_score") or 0.0)),
            reverse=True,
        )
        epss_trajectories = [
            {
                "signal_key": s["signal_key"],
                "root_product": s.get("root_product") or s.get("root_vendor"),
                "score": s["score"],
                "level": s["level"],
                "epss_score": s["epss_score"],
                "epss_delta_7d": s["epss_delta_7d"],
                "series": s["epss_series"],
            }
            for s in epss_candidates[:8]
        ]

        return {
            "mode": mode,
            "days": days,
            "dimension_labels": [label for _, label, _ in dim_specs],
            "daily_stacked": daily_stacked,
            "heatmap_14d": heatmap_14d,
            "heatmap_6d": heatmap_6d,
            "cvss_epss_matrix": matrix_points[:200],
            "epss_trajectories": epss_trajectories,
        }

    def get_deltas(self) -> dict[str, Any]:
        """Compare les deux derniers snapshots pour détecter les nouveautés et promotions."""
        run_ids = self.repo.get_latest_two_run_ids()
        if not run_ids:
            return {
                "current_run_id": None,
                "previous_run_id": None,
                "summary": {"new_count": 0, "promoted_count": 0, "riser_count": 0, "epss_jump_count": 0},
                "new_signals": [],
                "promoted": [],
                "score_risers": [],
                "epss_jumps": [],
            }
        cur_id = run_ids[0]
        cur_map = self.repo.get_snapshots_for_run(cur_id)
        if len(run_ids) < 2:
            # Premier run : pas de run précédent, on renvoie un delta vide explicite
            return {
                "current_run_id": cur_id,
                "previous_run_id": None,
                "summary": {"new_count": 0, "promoted_count": 0, "riser_count": 0, "epss_jump_count": 0},
                "new_signals": [],
                "promoted": [],
                "score_risers": [],
                "epss_jumps": [],
            }
        prev_id = run_ids[1]
        prev_map = self.repo.get_snapshots_for_run(prev_id)

        level_rank = {"Faible": 0, "Surveillance": 1, "Émergent": 2, "Imminent": 3}
        new_signals: list[dict[str, Any]] = []
        promoted: list[dict[str, Any]] = []
        score_risers: list[dict[str, Any]] = []
        epss_jumps: list[dict[str, Any]] = []

        for key, cur in cur_map.items():
            if key not in prev_map:
                new_signals.append(
                    {
                        "signal_key": key,
                        "score": cur["score"],
                        "level": cur["level"],
                        "root_product": cur.get("root_product"),
                    }
                )
                continue
            prev = prev_map[key]
            ds = int(cur["score"]) - int(prev["score"])
            if level_rank.get(cur["level"], 0) > level_rank.get(prev["level"], 0):
                promoted.append(
                    {
                        "signal_key": key,
                        "old_level": prev["level"],
                        "new_level": cur["level"],
                        "old_score": prev["score"],
                        "new_score": cur["score"],
                        "delta_score": ds,
                    }
                )
            elif ds >= 3:
                score_risers.append(
                    {
                        "signal_key": key,
                        "old_score": prev["score"],
                        "new_score": cur["score"],
                        "delta_score": ds,
                        "level": cur["level"],
                    }
                )
            de = float(cur.get("epss_score") or 0.0) - float(prev.get("epss_score") or 0.0)
            if de >= 0.01:
                epss_jumps.append(
                    {
                        "signal_key": key,
                        "old_epss": round(float(prev.get("epss_score") or 0.0), 4),
                        "new_epss": round(float(cur.get("epss_score") or 0.0), 4),
                        "delta_epss": round(de, 4),
                    }
                )

        new_signals.sort(key=lambda x: x["score"], reverse=True)
        promoted.sort(key=lambda x: x["new_score"], reverse=True)
        score_risers.sort(key=lambda x: x["delta_score"], reverse=True)
        epss_jumps.sort(key=lambda x: x["delta_epss"], reverse=True)

        return {
            "current_run_id": cur_id,
            "previous_run_id": prev_id,
            "summary": {
                "new_count": len(new_signals),
                "promoted_count": len(promoted),
                "riser_count": len(score_risers),
                "epss_jump_count": len(epss_jumps),
            },
            "new_signals": new_signals[:40],
            "promoted": promoted[:30],
            "score_risers": score_risers[:30],
            "epss_jumps": epss_jumps[:30],
        }

    def get_lead_times(self) -> dict[str, Any]:
        """Mesure le délai réel d'avance entre les sources détectrices et NVD / CISA KEV / CERT-FR."""
        grouped = self.repo.load_timeline_grouped()
        pairs: dict[str, list[float]] = {
            "first_vs_certfr": [],
            "first_vs_kev": [],
            "first_vs_nvd": [],
            "enisa_vs_certfr": [],
            "enisa_vs_kev": [],
            "psirt_vs_nvd": [],
        }
        examples: list[dict[str, Any]] = []
        first_winner_counts: dict[str, int] = defaultdict(int)

        psirt_ids = {
            "msrc_cvrf", "redhat_cve", "ubuntu_usn", "debian_dsa", "cisco_psirt",
            "fortinet_psirt", "paloalto_psirt", "aws_bulletins", "oracle_cpu",
            "linux_kernel_cve", "gitlab_security", "jenkins_security", "chrome_releases",
        }

        for sig_key, rows in grouped.items():
            dated: list[tuple[datetime, str, str]] = []
            for r in rows:
                dt = _parse_dt(r.get("published_at")) or _parse_dt(r.get("first_seen_at"))
                if dt:
                    dated.append((dt, r["source_id"], r["source_category"]))
            if not dated:
                continue
            dated.sort(key=lambda x: x[0])
            earliest_dt, earliest_src, _ = dated[0]
            if len(dated) >= 2:
                first_winner_counts[earliest_src] += 1

            by_src: dict[str, datetime] = {}
            for dt, sid, _ in dated:
                if sid not in by_src:
                    by_src[sid] = dt

            certfr_dts = [dt for sid, dt in by_src.items() if sid.startswith("certfr_")]
            certfr_dt = min(certfr_dts) if certfr_dts else None
            kev_dt = by_src.get("cisa_kev")
            nvd_dt = by_src.get("nvd_api")
            enisa_dt = by_src.get("enisa_euvd")
            psirt_dts = [dt for sid, dt in by_src.items() if sid in psirt_ids]
            psirt_dt = min(psirt_dts) if psirt_dts else None

            if certfr_dt and earliest_src != next((s for s in by_src if by_src[s] == certfr_dt), ""):
                diff_h = (certfr_dt - earliest_dt).total_seconds() / 3600.0
                if 0.0 <= diff_h <= 24 * 180:
                    pairs["first_vs_certfr"].append(diff_h)
            if kev_dt and earliest_src != "cisa_kev":
                diff_h = (kev_dt - earliest_dt).total_seconds() / 3600.0
                if 0.0 <= diff_h <= 24 * 365:
                    pairs["first_vs_kev"].append(diff_h)
            if nvd_dt and earliest_src != "nvd_api":
                diff_h = (nvd_dt - earliest_dt).total_seconds() / 3600.0
                if 0.0 <= diff_h <= 24 * 180:
                    pairs["first_vs_nvd"].append(diff_h)
            if enisa_dt and certfr_dt:
                diff_h = (certfr_dt - enisa_dt).total_seconds() / 3600.0
                if abs(diff_h) <= 24 * 180:
                    pairs["enisa_vs_certfr"].append(diff_h)
            if enisa_dt and kev_dt:
                diff_h = (kev_dt - enisa_dt).total_seconds() / 3600.0
                if abs(diff_h) <= 24 * 365:
                    pairs["enisa_vs_kev"].append(diff_h)
            if psirt_dt and nvd_dt:
                diff_h = (nvd_dt - psirt_dt).total_seconds() / 3600.0
                if abs(diff_h) <= 24 * 180:
                    pairs["psirt_vs_nvd"].append(diff_h)

            if len(dated) >= 2 and (kev_dt or certfr_dt):
                ref_label = "CISA KEV" if kev_dt else "CERT-FR"
                ref_dt = kev_dt or certfr_dt
                assert ref_dt is not None
                lead_h = round((ref_dt - earliest_dt).total_seconds() / 3600.0, 1)
                if 1.0 <= lead_h <= 24 * 365:
                    examples.append(
                        {
                            "signal_key": sig_key,
                            "first_source": earliest_src,
                            "reference_authority": ref_label,
                            "lead_hours": lead_h,
                            "lead_days": round(lead_h / 24.0, 1),
                        }
                    )

        def _stats(vals: list[float]) -> dict[str, Any]:
            if not vals:
                return {"samples": 0, "median_hours": None, "avg_hours": None, "median_days": None}
            med = round(statistics.median(vals), 1)
            avg = round(statistics.mean(vals), 1)
            return {
                "samples": len(vals),
                "median_hours": med,
                "avg_hours": avg,
                "median_days": round(med / 24.0, 1),
            }

        examples.sort(key=lambda e: e["lead_hours"], reverse=True)
        top_winners = [
            {"source_id": sid, "wins": cnt}
            for sid, cnt in sorted(first_winner_counts.items(), key=lambda p: p[1], reverse=True)[:10]
        ]
        comparisons = {k: _stats(v) for k, v in pairs.items()}
        return {
            "summary": {
                "signals_multi_source": sum(1 for rows in grouped.values() if len(rows) >= 2),
                "median_lead_before_certfr_hours": comparisons["first_vs_certfr"]["median_hours"],
                "median_lead_before_kev_hours": comparisons["first_vs_kev"]["median_hours"],
                "median_lead_before_nvd_hours": comparisons["first_vs_nvd"]["median_hours"],
            },
            "comparisons": comparisons,
            "earliest_source_ranking": top_winners,
            "examples": examples[:20],
        }
