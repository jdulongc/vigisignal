"""Générateur de synthèse exécutive et d'analyse approfondie de la posture des menaces (FR)."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

from app.services.analytics_service import AnalyticsService
from app.storage.repositories import Repository


def _parse_iso(raw: str | None) -> datetime | None:
    if not raw:
        return None
    s = str(raw).strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _build_posture_analysis(
    *,
    overview: dict[str, Any],
    signals: list[dict[str, Any]],
    deltas: dict[str, Any],
    lead_times: dict[str, Any],
    root_clusters: list[dict[str, Any]],
    downstream_clusters: list[dict[str, Any]],
    now: datetime,
) -> tuple[str, str, dict[str, Any], list[dict[str, Any]]]:
    cut_24 = now - timedelta(hours=24)
    cut_72 = now - timedelta(hours=72)

    imminent = [s for s in signals if s["level"] == "Imminent"]
    emergent = [s for s in signals if s["level"] == "Émergent"]
    elevated = [s for s in signals if s["level"] in ("Imminent", "Émergent")]
    pre_kev_high = [s for s in elevated if s.get("is_pre_kev")]
    pre_cert_high = [s for s in elevated if s.get("is_pre_certfr")]
    pre_cve = [s for s in signals if s.get("is_pre_cve")]
    reactivated = [s for s in signals if s.get("reactivated_legacy")]

    # Activité récente (24 h / 72 h)
    recent_24h_all: list[dict[str, Any]] = []
    recent_72h_all: list[dict[str, Any]] = []
    for s in signals:
        seen_dt = _parse_iso(s.get("first_seen_at"))
        pub_dt = _parse_iso(s.get("first_published_at"))
        ref_dt = max((d for d in (seen_dt, pub_dt) if d is not None), default=None)
        if not ref_dt:
            continue
        if ref_dt >= cut_24:
            recent_24h_all.append(s)
        if ref_dt >= cut_72:
            recent_72h_all.append(s)

    recent_24h_sorted = sorted(
        recent_24h_all if recent_24h_all else recent_72h_all,
        key=lambda s: (str(s.get("first_seen_at") or s.get("first_published_at") or ""), s.get("score", 0)),
        reverse=True,
    )
    recent_24h_feed = recent_24h_sorted[:12]

    # Dynamique d'exploitation
    epss_high_pre_kev = [s for s in signals if s.get("is_pre_kev") and (s.get("epss_score") or 0) >= 0.50]
    epss_all_high = [s for s in signals if (s.get("epss_score") or 0) >= 0.50]
    epss_accel = sorted(
        [s for s in signals if (s.get("epss_delta_7d") or 0) >= 0.05],
        key=lambda s: float(s.get("epss_delta_7d") or 0),
        reverse=True,
    )
    active_exp_count = sum(1 for s in signals if s.get("has_active_exploitation"))
    nuclei_count = sum(1 for s in signals if s.get("has_nuclei"))
    poc_count = sum(1 for s in signals if s.get("has_poc"))
    top_accel = epss_accel[0] if epss_accel else None

    # Supply-chain & CWE dominantes
    transverse = [s for s in signals if len(s.get("downstream_vendors") or []) >= 2]
    cwe_counter: Counter[str] = Counter()
    for s in signals:
        if s["level"] in ("Imminent", "Émergent", "Surveillance"):
            for cwe in s.get("cwes") or []:
                cwe_counter[str(cwe)] += 1
    top_cwes = [{"cwe": k, "count": v} for k, v in cwe_counter.most_common(4)]
    top_roots = [
        {"name": c["name"], "count_7d": c["signal_count_7d"], "imminent": c["imminent_count"], "max_score": c["max_score"]}
        for c in root_clusters[:3]
    ]

    # Indice de tension composite (0–100) calibré pour éviter la saturation prématurée
    ds = deltas.get("summary") or {}
    raw_tension = (
        min(30, len(imminent) * 6)
        + min(16, len(pre_kev_high) * 2)
        + min(15, len(epss_accel) * 3)
        + min(12, len(epss_high_pre_kev) * 0.6)
        + min(8, active_exp_count * 0.5)
        + min(6, nuclei_count * 2)
        + min(8, ds.get("promoted_count", 0) * 3 + (2 if ds.get("new_count", 0) >= 20 else 0))
        + min(5, len(reactivated) * 1.5)
    )
    tension_index = max(0, min(100, int(round(raw_tension))))

    # Posture globale cohérente avec l'indice et les seuils 58/40/22
    if tension_index >= 72 or len(imminent) >= 6:
        posture = "Critique"
        posture_detail = "Plusieurs signaux imminents et vulnérabilités pré-KEV à fort EPSS convergent avec un risque d'exploitation rapide."
    elif tension_index >= 48 or len(imminent) >= 2 or len(pre_kev_high) >= 6:
        posture = "Élevée"
        posture_detail = "Tension soutenue sur des composants exposés avec accélération EPSS ou propagation multi-éditeurs en aval."
    elif tension_index >= 25 or len(imminent) >= 1 or len(pre_kev_high) >= 3:
        posture = "Modérée"
        posture_detail = "Quelques signaux précurseurs méritent une revue prioritaire sous 72 h avant leur éventuelle entrée dans CISA KEV."
    else:
        posture = "Sous contrôle"
        posture_detail = "Aucun signal imminent majeur détecté sur le périmètre surveillé."

    # Tendance inter-collectes
    promoted_n = int(ds.get("promoted_count", 0))
    epss_jump_n = int(ds.get("epss_jump_count", 0))
    riser_n = int(ds.get("riser_count", 0))
    new_n = int(ds.get("new_count", 0))
    if promoted_n >= 1 or epss_jump_n >= 2 or riser_n >= 4:
        trend = "En hausse"
        trend_detail = f"{promoted_n} promotion(s) de niveau, {riser_n} hausse(s) de score et {epss_jump_n} saut(s) EPSS depuis la collecte précédente."
    elif new_n >= 10:
        trend = "Active"
        trend_detail = f"+{new_n} nouveaux signaux ingérés sans promotion brutale de niveau."
    else:
        trend = "Stable"
        trend_detail = "Peu de variations de score entre les deux dernières collectes (flux officiels calmes / en cache 304)."

    # Synthèse analytique rédigée (français)
    root_txt = ", ".join(r["name"] for r in top_roots[:3]) if top_roots else "aucun composant dominant"
    accel_txt = (
        f"La plus forte accélération EPSS concerne {top_accel['signal_key']} ({(top_accel.get('epss_delta_7d') or 0)*100:+.1f} pts sur 7 j)."
        if top_accel
        else "Aucune accélération EPSS Δ7j brutale détectée sur le lot courant."
    )
    lead_kev = (lead_times.get("summary") or {}).get("median_lead_before_kev_hours")
    lead_txt = f" L'avance médiane mesurée avant CISA KEV est de {lead_kev} h." if lead_kev is not None else ""
    executive_narrative = (
        f"Indice de tension à {tension_index}/100 (tendance : {trend.lower()}). "
        f"{len(imminent)} signal(aux) imminent(s) et {len(emergent)} émergent(s) sont actifs, dont {len(pre_kev_high)} encore absents de CISA KEV "
        f"et {len(epss_high_pre_kev)} affichant déjà un EPSS ≥ 50 % hors KEV. "
        f"Sur les 24 dernières heures, {len(recent_24h_all)} détections ont été enregistrées ({len(recent_72h_all)} sur 72 h) ; "
        f"la pression se concentre sur : {root_txt}. {accel_txt}{lead_txt}"
    )

    # 4 axes de diagnostic structurés
    cached_n = int(overview.get("sources_cached_304", 0))
    enabled_n = max(1, int(overview.get("sources_enabled", 1)))
    cache_pct = int(round((cached_n / enabled_n) * 100))
    lts = lead_times.get("summary") or {}

    risk_drivers = [
        {
            "key": "exploitation",
            "title": "Dynamique d'exploitation",
            "severity": "high" if (len(epss_high_pre_kev) >= 3 or len(epss_accel) >= 2) else ("medium" if epss_all_high else "low"),
            "headline": f"{len(epss_high_pre_kev)} pré-KEV à EPSS ≥ 50 %",
            "metrics": [
                {"label": "EPSS ≥ 50 % (total)", "value": str(len(epss_all_high))},
                {"label": "Accélérations Δ7j ≥ 5 pts", "value": str(len(epss_accel))},
                {"label": "Exploit. active / Nuclei / PoC", "value": f"{active_exp_count} / {nuclei_count} / {poc_count}"},
                {
                    "label": "Pic Δ7j",
                    "value": f"{top_accel['signal_key']} ({(top_accel.get('epss_delta_7d') or 0)*100:+.1f})"
                    if top_accel
                    else "—",
                },
            ],
        },
        {
            "key": "anticipation",
            "title": "Fenêtre d'anticipation",
            "severity": "high" if len(pre_kev_high) >= 4 else ("medium" if pre_kev_high else "low"),
            "headline": f"{len(pre_kev_high)} signaux prioritaires pré-KEV",
            "metrics": [
                {"label": "Pré-CERT-FR prioritaires", "value": str(len(pre_cert_high))},
                {"label": "Avis pré-CVE actifs", "value": str(len(pre_cve))},
                {"label": "Avance méd. pré-CERT-FR", "value": f"{lts.get('median_lead_before_certfr_hours')} h" if lts.get("median_lead_before_certfr_hours") is not None else "n/a"},
                {"label": "Avance méd. pré-KEV", "value": f"{lts.get('median_lead_before_kev_hours')} h" if lts.get("median_lead_before_kev_hours") is not None else "n/a"},
            ],
        },
        {
            "key": "supply_chain",
            "title": "Concentration & Propagation aval",
            "severity": "high" if len(transverse) >= 5 else ("medium" if transverse else "low"),
            "headline": f"{len(transverse)} failles transverses (≥ 2 aval)",
            "metrics": [
                {"label": "Top composants racines", "value": ", ".join(r["name"] for r in top_roots[:2]) or "—"},
                {"label": "Top éditeurs aval", "value": ", ".join(c["name"] for c in downstream_clusters[:2]) or "—"},
                {"label": "CWE dominantes", "value": ", ".join(f"{c['cwe']} ({c['count']})" for c in top_cwes[:3]) or "—"},
            ],
            "top_cwes": top_cwes,
        },
        {
            "key": "freshness_hygiene",
            "title": "Activité récente & Anti-bruit",
            "severity": "medium" if reactivated else "ok",
            "headline": f"{len(recent_24h_all)} détections / 24 h ({len(recent_72h_all)} / 72 h)",
            "metrics": [
                {"label": "Delta collecte", "value": f"+{new_n} nouv. / {promoted_n} prom."},
                {"label": "Santé sources / cache 304", "value": f"{overview['sources_ok']}/{enabled_n} ({cache_pct} % cache)"},
                {"label": "Vieilles CVE filtrées (>180 j)", "value": str(overview.get("age_decayed_count", 0))},
                {"label": "Anciennes CVE réactivées", "value": str(len(reactivated))},
            ],
        },
    ]

    # Recommandations SOC actionnables et nominatives
    recommendations: list[dict[str, str]] = []
    if imminent:
        keys = ", ".join(s["signal_key"] for s in imminent[:3])
        recommendations.append(
            {
                "priority": "24 h",
                "action": f"Traiter en priorité les signaux imminents ({keys}) : vérifier l'exposition Internet et déployer les correctifs ou mitigations.",
            }
        )
    if epss_high_pre_kev:
        sample = ", ".join(s["signal_key"] for s in sorted(epss_high_pre_kev, key=lambda x: x.get("epss_score") or 0, reverse=True)[:3])
        recommendations.append(
            {
                "priority": "48 h",
                "action": f"Anticiper l'entrée KEV sur {len(epss_high_pre_kev)} vulnérabilité(s) pré-KEV à EPSS ≥ 50 % ({sample}) : inventaire d'actifs et règles de détection.",
            }
        )
    if top_accel and (top_accel.get("epss_delta_7d") or 0) >= 0.08:
        recommendations.append(
            {
                "priority": "48 h",
                "action": f"Surveiller l'accélération rapide sur {top_accel['signal_key']} ({(top_accel.get('epss_delta_7d') or 0)*100:+.1f} pts EPSS en 7 j — {top_accel.get('root_product') or top_accel.get('root_vendor')}).",
            }
        )
    if transverse:
        top_t = sorted(transverse, key=lambda x: len(x.get("downstream_vendors") or []), reverse=True)[0]
        recommendations.append(
            {
                "priority": "72 h",
                "action": f"Contrôler les dépendances embarquées pour {top_t['root_product'] or top_t['root_vendor']} ({top_t['signal_key']}, relayé par {', '.join((top_t.get('downstream_vendors') or [])[:3])}).",
            }
        )
    if reactivated:
        keys = ", ".join(s["signal_key"] for s in reactivated[:3])
        recommendations.append(
            {
                "priority": "72 h",
                "action": f"Confirmer la remédiation sur {len(reactivated)} ancienne(s) CVE réactivée(s) ({keys}) suite à un signal actif récent.",
            }
        )
    if not recommendations:
        recommendations.append(
            {
                "priority": "7 j",
                "action": "Maintenir la veille nominale et vérifier les prochaines collectes planifiées.",
            }
        )

    posture_analysis = {
        "tension_index": tension_index,
        "trend": trend,
        "trend_detail": trend_detail,
        "executive_narrative": executive_narrative,
        "activity_24h_count": len(recent_24h_all),
        "activity_72h_count": len(recent_72h_all),
        "risk_drivers": risk_drivers,
        "top_cwes": top_cwes,
        "recommendations": recommendations[:5],
    }
    return posture, posture_detail, posture_analysis, recent_24h_feed


class BriefService:
    """Construit la note exécutive dynamique (posture enrichie, 24h, pré-KEV 72h, veille 7j)."""

    def __init__(self, repo: Repository, analytics: AnalyticsService) -> None:
        self.repo = repo
        self.analytics = analytics

    def generate_brief(self) -> dict[str, Any]:
        overview = self.analytics.get_overview()
        signals = self.repo.list_signals(limit=1500)
        deltas = self.analytics.get_deltas()
        lead_times = self.analytics.get_lead_times()
        root_clusters = self.repo.list_clusters("root_component", limit=8)
        downstream_clusters = self.repo.list_clusters("downstream_vendor", limit=8)
        now = datetime.now(timezone.utc)

        imminent = [s for s in signals if s["level"] == "Imminent"]
        emergent_pre_kev = [s for s in signals if s["level"] in ("Imminent", "Émergent") and s["is_pre_kev"]]
        watch_7d = [s for s in signals if s["level"] == "Surveillance"][:12]
        pre_cve = [s for s in signals if s["is_pre_cve"]][:10]
        reactivated = [s for s in signals if s["reactivated_legacy"]][:10]

        posture, posture_detail, posture_analysis, recent_24h = _build_posture_analysis(
            overview=overview,
            signals=signals,
            deltas=deltas,
            lead_times=lead_times,
            root_clusters=root_clusters,
            downstream_clusters=downstream_clusters,
            now=now,
        )

        return {
            "generated_at": now.replace(microsecond=0).isoformat(),
            "posture": posture,
            "posture_detail": posture_detail,
            "posture_analysis": posture_analysis,
            "overview": overview,
            "recent_24h": recent_24h,
            "urgences_24h": imminent[:12],
            "anticipation_pre_kev_72h": [s for s in emergent_pre_kev if s not in imminent[:12]][:15],
            "pre_cve_watch": pre_cve,
            "reactivated_legacy": reactivated,
            "veille_7j": watch_7d,
            "delta_summary": deltas["summary"],
            "delta_promoted": deltas["promoted"][:8],
            "lead_times_summary": lead_times["summary"],
            "top_root_clusters": root_clusters,
            "top_downstream_clusters": downstream_clusters,
        }
