"""Générateur de synthèse exécutive des menaces en français."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from app.services.analytics_service import AnalyticsService
from app.storage.repositories import Repository


class BriefService:
    """Construit la note exécutive dynamique (posture, 24h, pré-KEV 72h, veille 7j)."""

    def __init__(self, repo: Repository, analytics: AnalyticsService) -> None:
        self.repo = repo
        self.analytics = analytics

    def generate_brief(self) -> dict[str, Any]:
        overview = self.analytics.get_overview()
        signals = self.repo.list_signals(limit=500)
        deltas = self.analytics.get_deltas()
        lead_times = self.analytics.get_lead_times()
        root_clusters = self.repo.list_clusters("root_component", limit=8)
        downstream_clusters = self.repo.list_clusters("downstream_vendor", limit=8)

        imminent = [s for s in signals if s["level"] == "Imminent"]
        emergent_pre_kev = [s for s in signals if s["level"] in ("Imminent", "Émergent") and s["is_pre_kev"]]
        watch_7d = [s for s in signals if s["level"] == "Surveillance"][:12]
        pre_cve = [s for s in signals if s["is_pre_cve"]][:10]
        reactivated = [s for s in signals if s["reactivated_legacy"]][:10]

        n_imm = len(imminent)
        n_pk = len(emergent_pre_kev)
        if n_imm >= 8 or overview["pre_kev_priority"] >= 15:
            posture = "Critique"
            posture_detail = "Plusieurs signaux faibles convergents et vulnérabilités pré-KEV présentent une dynamique d'exploitation élevée."
        elif n_imm >= 3 or n_pk >= 8:
            posture = "Élevée"
            posture_detail = "Tension active détectée sur des composants exposés avec accélération EPSS ou disponibilité d'outillage (PoC/Nuclei)."
        elif n_imm >= 1 or n_pk >= 3:
            posture = "Modérée"
            posture_detail = "Quelques signaux précurseurs méritent une revue prioritaire sous 72 h avant leur éventuelle entrée dans CISA KEV."
        else:
            posture = "Sous contrôle"
            posture_detail = "Aucun signal imminent majeur détecté sur le périmètre surveillé."

        return {
            "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            "posture": posture,
            "posture_detail": posture_detail,
            "overview": overview,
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
