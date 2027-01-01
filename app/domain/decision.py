"""Arbre de décision explicite et versionné VigiSignal v3 (2 dimensions, 3 files).

Réponses de la section 5 de l'audit :
- Veille globale CTI (file par défaut : `early_signal`, puis `confirmed_exploited`, puis `context`).
- Pas d'inventaire/assets → 2 dimensions claires :
    1) Exploitation : confirmed | likely | poc | none | unknown
    2) Impact       : critical  | high   | medium | low | unknown
  + Niveau de confiance pondéré par la fiabilité (`reliability`) des sources indépendantes.
- Zéro bonus « absent de NVD / CERT-FR / KEV / cvelist_v5 » (constat #3).
- Zéro exploitation active déduite d'une regex de texte libre (constat #2).
- « Pré-KEV » / « Pré-CERT-FR » / « Pré-NVD » deviennent des statuts tri-état affichés.
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

RULES_VERSION = "2027.01.1"

_IMPACT_RCE_RE = re.compile(
    r"\b(?:remote code execution|code execution|command injection|os command|deserialization|arbitrary code|rce)\b",
    re.I,
)
_IMPACT_AUTH_BYPASS_RE = re.compile(
    r"\b(?:authentication bypass|auth bypass|pre-?auth|unauthenticated|missing authentication|improper authentication)\b",
    re.I,
)
_IMPACT_PRIVESC_RE = re.compile(
    r"\b(?:privilege escalation|elevation of privilege|privesc|root access|admin access)\b",
    re.I,
)
_IMPACT_DISCLOSURE_RE = re.compile(
    r"\b(?:information disclosure|sql injection|sqli|ssrf|path traversal|arbitrary file read|xxe)\b",
    re.I,
)
_IMPACT_DOS_RE = re.compile(r"\b(?:denial of service|dos|crash|resource exhaustion)\b", re.I)

_CRITICAL_CWES = {
    "CWE-78",   # OS command injection
    "CWE-94",   # Code injection
    "CWE-502",  # Deserialization
    "CWE-287",  # Improper auth
    "CWE-306",  # Missing auth
    "CWE-787",  # Out-of-bounds write
    "CWE-416",  # Use after free
    "CWE-89",   # SQLi
    "CWE-918",  # SSRF
}

_IMPACT_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}
_EXPL_ORDER = {"confirmed": 4, "likely": 3, "poc": 2, "none": 1, "unknown": 0}
_LANE_ORDER = {"confirmed_exploited": 2, "early_signal": 1, "context": 0}


def compute_rules_hash(sources_yaml: Path | None = None) -> str:
    """Hash déterministe du code des règles + sources.yaml pour traçabilité & replay."""
    h = hashlib.sha256()
    h.update(RULES_VERSION.encode("utf-8"))
    h.update(Path(__file__).read_bytes())
    if sources_yaml and sources_yaml.exists():
        h.update(sources_yaml.read_bytes())
    return h.hexdigest()[:16]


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


def compute_impact_dimension(
    *,
    title: str,
    summary: str,
    cvss_score: float | None,
    cvss_vector: str | None,
    cwes: list[str],
    ssvc: dict[str, str],
) -> tuple[str, str]:
    """Évalue la dimension Impact (`critical | high | medium | low | unknown`) + explication FR."""
    vec = (cvss_vector or "").upper()
    is_net = "AV:N" in vec
    is_unauth = "PR:N" in vec
    is_no_ui = "UI:N" in vec
    txt = f"{title} {summary}"
    reasons: list[str] = []

    has_rce = bool(_IMPACT_RCE_RE.search(txt))
    has_auth_bypass = bool(_IMPACT_AUTH_BYPASS_RE.search(txt))
    has_privesc = bool(_IMPACT_PRIVESC_RE.search(txt))
    has_disc = bool(_IMPACT_DISCLOSURE_RE.search(txt))
    has_dos = bool(_IMPACT_DOS_RE.search(txt))
    crit_cwes = [c for c in (cwes or []) if str(c).upper() in _CRITICAL_CWES]

    if has_rce:
        reasons.append("RCE")
    elif has_auth_bypass:
        reasons.append("contournement d'auth")
    elif has_privesc:
        reasons.append("élévation de privilèges")
    elif has_disc:
        reasons.append("injection / accès aux données")
    elif has_dos:
        reasons.append("déni de service")

    if is_net and is_unauth:
        reasons.append("réseau sans authentification (AV:N/PR:N)")
    elif is_net:
        reasons.append("exposé réseau (AV:N)")
    if is_no_ui and is_net:
        reasons.append("sans interaction (UI:N)")
    if ssvc.get("technical_impact") == "total":
        reasons.append("impact SSVC total")
    if cvss_score is not None:
        reasons.append(f"CVSS {cvss_score:.1f}")
    elif crit_cwes:
        reasons.append(crit_cwes[0])

    # Arbre de décision explicite
    if (
        (cvss_score is not None and cvss_score >= 9.0)
        or (has_rce and is_net and is_unauth)
        or (ssvc.get("technical_impact") == "total" and is_net and is_unauth)
        or (has_rce and has_auth_bypass)
    ):
        level = "critical"
    elif (
        (cvss_score is not None and cvss_score >= 7.0)
        or has_rce
        or has_auth_bypass
        or ssvc.get("technical_impact") == "total"
        or (has_privesc and crit_cwes)
    ):
        level = "high"
    elif (cvss_score is not None and cvss_score >= 4.0) or has_privesc or has_disc or has_dos:
        level = "medium"
    elif cvss_score is not None:
        level = "low"
    else:
        level = "unknown"

    return level, (", ".join(reasons[:4]) if reasons else "Gravité non documentée")


def compute_exploitation_dimension(features: dict[str, Any]) -> tuple[str, str, list[str]]:
    """Évalue la dimension Exploitation (`confirmed | likely | poc | none | unknown`)."""
    kev_state = features.get("kev_state") or "unknown"
    epss_state = features.get("epss_state") or "not_fetched"
    epss_val = features.get("epss_value")
    d7 = features.get("epss_delta_7d")
    model_shifted = bool(features.get("epss_model_shifted"))
    ssvc = features.get("ssvc") or {}
    evidence: list[str] = list(features.get("exploitation_evidence_ids") or [])
    structured_src = features.get("active_exploitation_source")
    has_verified_poc = bool(features.get("has_verified_poc"))
    has_hint_poc = bool(features.get("has_hint_poc"))
    has_nuclei_added = bool(features.get("has_nuclei_added"))
    advisory_diff_exploited = bool(features.get("advisory_diff_exploited"))
    primary_72h = int(features.get("primary_orgs_72h") or 0)
    primary_total = int(features.get("primary_orgs_count") or 0)
    has_zdi = bool(features.get("has_zdi"))
    age_days = features.get("age_days")
    is_recent_pub = age_days is None or age_days <= 90
    has_fresh_activity = bool(features.get("has_fresh_activity"))
    d7_valid = None if model_shifted else d7

    # 1. Confirmée : uniquement depuis des champs structurés de référence/éditeur
    if kev_state == "yes":
        kdate = features.get("kev_date") or ""
        return "confirmed", f"Catalogue CISA KEV{f' ({kdate})' if kdate else ''}", evidence
    if structured_src:
        label = {
            "msrc_cvrf": "MSRC Exploited:Yes",
            "enisa_euvd": "ENISA EUVD exploitedSince",
            "circl_sightings": "CIRCL Sighting (exploited)",
            "certfr_alerte": "Alerte ANSSI / CERT-FR",
            "ssvc_active": "CISA SSVC active",
        }.get(structured_src, f"Source structurée ({structured_src})")
        return "confirmed", label, evidence
    if ssvc.get("exploitation") == "active":
        return "confirmed", "CISA SSVC Exploitation=active", evidence

    # 2. Probable (signal fort pré-KEV)
    if d7_valid is not None and d7_valid >= 0.10:
        return "likely", f"Accélération EPSS +{d7_valid * 100:.1f} pts sur 7 j", evidence
    if epss_val is not None and epss_val >= 0.40 and (is_recent_pub or has_fresh_activity):
        return "likely", f"EPSS élevé ({epss_val * 100:.1f} %) sur vulnérabilité active", evidence
    if has_verified_poc and (
        (epss_val is not None and epss_val >= 0.10)
        or has_nuclei_added
        or advisory_diff_exploited
        or primary_72h >= 2
    ):
        parts = ["PoC vérifié"]
        if has_nuclei_added:
            parts.append("template Nuclei ajouté")
        if advisory_diff_exploited:
            parts.append("avis éditeur modifié")
        if epss_val is not None and epss_val >= 0.10:
            parts.append(f"EPSS {epss_val * 100:.1f} %")
        if primary_72h >= 2:
            parts.append(f"{primary_72h} sources primaires / 72 h")
        return "likely", " + ".join(parts), evidence
    if advisory_diff_exploited:
        return "likely", "Avis éditeur modifié (mention d'exploitation ajoutée)", evidence

    # 3. PoC / exposition précoce
    if has_nuclei_added:
        return "poc", "Nouveau template Nuclei fusionné (scan de masse)", evidence
    if has_verified_poc:
        return "poc", f"PoC vérifié ({features.get('poc_source') or 'source vérifiée'})", evidence
    if ssvc.get("exploitation") == "poc":
        return "poc", "CISA SSVC Exploitation=poc", evidence
    if has_zdi:
        return "poc", "Avis Zero Day Initiative (ZDI)", evidence
    if d7_valid is not None and d7_valid >= 0.05:
        return "poc", f"Hausse EPSS +{d7_valid * 100:.1f} pts sur 7 j", evidence
    if epss_val is not None and epss_val >= 0.15 and (is_recent_pub or has_fresh_activity):
        return "poc", f"EPSS notable ({epss_val * 100:.1f} %)", evidence
    if has_hint_poc and primary_total >= 1:
        # Un PoC « indice » (ex. dépôt GitHub non vérifié) ne peut JAMAIS monter au-delà de `poc` faible.
        return "poc", "Indice PoC non vérifié (corroboration requise)", evidence

    # 4. Aucune preuve vs inconnu
    if epss_state == "ok":
        return "none", f"Aucune preuve d'exploitation (EPSS {(epss_val or 0.0) * 100:.1f} %)", evidence
    return "unknown", "EPSS non récupéré et aucune preuve d'exploitation", evidence


def compute_confidence(features: dict[str, Any]) -> dict[str, Any]:
    """Calcule la confiance à partir des organisations primaires indépendantes & de `reliability`."""
    primary_count = int(features.get("primary_orgs_count") or 0)
    reliability_sum = float(features.get("reliability_sum") or 0.0)
    contradictions = list(features.get("contradictions") or [])
    has_ref = features.get("kev_state") == "yes" or features.get("certfr_state") == "yes"

    if (primary_count >= 2 and reliability_sum >= 2.2) or (has_ref and primary_count >= 1):
        level = "high"
    elif primary_count >= 1 or has_ref or reliability_sum >= 1.2:
        level = "medium"
    else:
        level = "low"
    if contradictions and level == "high":
        level = "medium"
    return {
        "level": level,
        "primary_sources": primary_count,
        "contradictions": contradictions,
    }


def compute_changes_since_last_run(
    prev_snapshot: dict[str, Any] | None,
    *,
    is_first_run: bool,
    current_lane: str,
    kev_state: str,
    epss_val: float | None,
    has_verified_poc: bool,
    primary_sources_count: int,
    advisory_modified_diff: str | None,
) -> list[dict[str, Any]]:
    """Construit la liste structurée `changes_since_last_run` (vide sur le 1er run)."""
    if is_first_run:
        return []
    changes: list[dict[str, Any]] = []
    if prev_snapshot is None:
        changes.append({"type": "new", "label": "Nouveau signal"})
    else:
        if prev_snapshot.get("kev_state") != "yes" and kev_state == "yes":
            changes.append({"type": "kev_added", "label": "Entré dans CISA KEV"})
        prev_lane = str(prev_snapshot.get("lane") or "context")
        if _LANE_ORDER.get(current_lane, 0) > _LANE_ORDER.get(prev_lane, 0):
            lane_fr = "Confirmé exploité" if current_lane == "confirmed_exploited" else "Signal précoce"
            changes.append({"type": "lane_promoted", "label": f"Promu en {lane_fr}"})
        prev_epss = prev_snapshot.get("epss_value")
        if prev_epss is not None and epss_val is not None:
            diff = epss_val - float(prev_epss)
            if diff >= 0.05:
                changes.append(
                    {
                        "type": "epss_jump",
                        "label": f"EPSS {float(prev_epss) * 100:.0f}%→{epss_val * 100:.0f}%",
                        "from": round(float(prev_epss), 4),
                        "to": round(epss_val, 4),
                    }
                )
        if not prev_snapshot.get("has_verified_poc") and has_verified_poc:
            changes.append({"type": "new_poc", "label": "Nouveau PoC vérifié"})
        if int(primary_sources_count) > int(prev_snapshot.get("primary_sources_count") or 0):
            changes.append({"type": "new_primary_source", "label": "+1 source primaire"})
    if advisory_modified_diff:
        changes.append({"type": "advisory_modified", "label": f"Avis modifié : {advisory_modified_diff[:60]}"})
    return changes


def evaluate_signal_v3(
    features: dict[str, Any],
    *,
    run_id: str,
    run_clock: datetime,
    rules_version: str = RULES_VERSION,
    prev_snapshot: dict[str, Any] | None = None,
    is_first_run: bool = False,
) -> dict[str, Any]:
    """Applique l'arbre de décision v3 complet pour produire une fiche signal autonome."""
    expl_level, expl_why, expl_evidence = compute_exploitation_dimension(features)
    imp_level, imp_why = compute_impact_dimension(
        title=features.get("title") or "",
        summary=features.get("summary") or "",
        cvss_score=features.get("cvss_score"),
        cvss_vector=features.get("cvss_vector"),
        cwes=features.get("cwes") or [],
        ssvc=features.get("ssvc") or {},
    )
    confidence = compute_confidence(features)

    age_days = features.get("age_days")
    is_fresh = (age_days is None) or (age_days <= 90) or bool(features.get("has_fresh_activity"))
    has_only_hint_poc = (
        bool(features.get("has_hint_poc"))
        and not bool(features.get("has_verified_poc"))
        and not bool(features.get("has_nuclei_added"))
        and not bool(features.get("has_zdi"))
        and not bool(features.get("advisory_diff_exploited"))
        and ((features.get("epss_delta_7d") or 0.0) < 0.05 or bool(features.get("epss_model_shifted")))
        and ((features.get("epss_value") or 0.0) < 0.15)
    )
    is_pre_cve_zdi = bool(features.get("is_pre_cve")) and bool(features.get("has_zdi_upcoming"))

    # Routage explicite vers les 3 files (veille globale CTI, calibré haute conviction)
    epss_v_raw = features.get("epss_value")
    d7_valid = None if features.get("epss_model_shifted") else features.get("epss_delta_7d")
    poc_escalated = (
        bool(features.get("has_nuclei_added"))
        or bool(features.get("advisory_diff_exploited"))
        or (d7_valid is not None and d7_valid >= 0.05)
        or (epss_v_raw is not None and epss_v_raw >= 0.15 and imp_level in ("critical", "high"))
        or (bool(features.get("has_verified_poc")) and imp_level == "critical")
        or (is_pre_cve_zdi and imp_level == "critical")
    )
    if expl_level == "confirmed":
        lane = "confirmed_exploited"
        suggested_action = "mitigate" if features.get("patch_state") != "available" else "patch"
    elif is_fresh and (
        expl_level == "likely"
        or (expl_level == "poc" and not has_only_hint_poc and poc_escalated)
        or (is_pre_cve_zdi and imp_level == "critical")
    ):
        lane = "early_signal"
        suggested_action = "verify_exposure" if imp_level in ("critical", "high") else "watch"
    else:
        lane = "context"
        suggested_action = "watch" if expl_level in ("poc", "likely") else "none"

    # Clé de tri secondaire déterministe (NE REMPLACE PAS les 2 dimensions, sert uniquement à ordonner une file)
    epss_v = float(features.get("epss_value") or 0.0)
    d7_v = 0.0 if features.get("epss_model_shifted") else max(0.0, float(features.get("epss_delta_7d") or 0.0))
    priority_rank = (
        _EXPL_ORDER.get(expl_level, 0) * 100
        + _IMPACT_ORDER.get(imp_level, 0) * 25
        + (20 if confidence["level"] == "high" else 10 if confidence["level"] == "medium" else 0)
        + int(round(min(30.0, epss_v * 30.0)))
        + int(round(min(25.0, d7_v * 100.0)))
        + (10 if features.get("watchlist_match") else 0)
        + (12 if features.get("advisory_diff_exploited") else 0)
        + (8 if features.get("has_nuclei_added") else 0)
    )

    changes = compute_changes_since_last_run(
        prev_snapshot,
        is_first_run=is_first_run,
        current_lane=lane,
        kev_state=features.get("kev_state") or "unknown",
        epss_val=features.get("epss_value"),
        has_verified_poc=bool(features.get("has_verified_poc")),
        primary_sources_count=confidence["primary_sources"],
        advisory_modified_diff=features.get("advisory_modified_diff"),
    )

    return {
        "signal_key": features["signal_key"],
        "cve_id": features.get("cve_id"),
        "title": features.get("title") or features["signal_key"],
        "title_plain": features.get("title_plain") or features.get("title") or features["signal_key"],
        "summary": features.get("summary") or "",
        "lane": lane,
        "priority_rank": priority_rank,
        "exploitation": {
            "level": expl_level,
            "why": expl_why,
            "evidence_ids": expl_evidence[:8],
        },
        "impact": {
            "level": imp_level,
            "why": imp_why,
        },
        "confidence": confidence,
        "status_refs": {
            "kev": {"state": features.get("kev_state") or "unknown", "date": features.get("kev_date")},
            "certfr": {"state": features.get("certfr_state") or "unknown", "url": features.get("certfr_url")},
            "nvd": {"state": features.get("nvd_state") or "unknown"},
            "epss": {
                "value": features.get("epss_value"),
                "percentile": features.get("epss_percentile"),
                "delta_7d": None if features.get("epss_model_shifted") else features.get("epss_delta_7d"),
                "delta_30d": None if features.get("epss_model_shifted") else features.get("epss_delta_30d"),
                "as_of": features.get("epss_as_of"),
                "state": features.get("epss_state") or "not_fetched",
                "series": features.get("epss_series") or [],
            },
            "patch": {"state": features.get("patch_state") or "unknown", "version": features.get("patch_version")},
        },
        "product": {
            "vendor": features.get("root_vendor") or "Inconnu",
            "name": features.get("root_product") or "Non identifié",
            "cpe": features.get("root_cpe"),
            "purl": features.get("root_purl"),
            "attribution_source": features.get("attribution_source") or "unknown",
            "downstream_vendors": features.get("downstream_vendors") or [],
        },
        "cvss_score": features.get("cvss_score"),
        "cvss_vector": features.get("cvss_vector"),
        "cwes": features.get("cwes") or [],
        "sources": features.get("sources") or [],
        "source_count": len(features.get("sources") or []),
        "changes_since_last_run": changes,
        "observation_window": {
            "from": features.get("observation_from"),
            "to": features.get("observation_to"),
        },
        "suggested_action": suggested_action,
        "watchlist_match": bool(features.get("watchlist_match")),
        "ai_summary": features.get("ai_summary"),
        "provenance": {
            "rules_version": rules_version,
            "run_id": run_id,
            "computed_at": run_clock.replace(microsecond=0).isoformat(),
        },
        "first_published_at": features.get("first_published_at"),
        "first_seen_at": features.get("first_seen_at") or run_clock.replace(microsecond=0).isoformat(),
        "last_seen_at": features.get("last_seen_at") or run_clock.replace(microsecond=0).isoformat(),
        "_has_verified_poc": bool(features.get("has_verified_poc")),
    }


def should_wake_snooze(triage: dict[str, Any] | None, signal: dict[str, Any]) -> bool:
    """Détermine si un signal mis en snooze doit se réveiller suite à un changement significatif."""
    if not triage or triage.get("state") != "snoozed":
        return False
    conds = set(triage.get("snooze_conditions") or ["kev", "new_poc", "epss_delta>0.1", "lane_promoted", "advisory_modified"])
    change_types = {c.get("type") for c in (signal.get("changes_since_last_run") or [])}
    snap = triage.get("snoozed_state") or {}

    if "kev" in conds and ("kev_added" in change_types or (snap.get("kev_state") != "yes" and signal["status_refs"]["kev"]["state"] == "yes")):
        return True
    if "new_poc" in conds and "new_poc" in change_types:
        return True
    if "lane_promoted" in conds and "lane_promoted" in change_types:
        return True
    if "advisory_modified" in conds and "advisory_modified" in change_types:
        return True
    if "epss_delta>0.1" in conds:
        prev_epss = snap.get("epss_value")
        cur_epss = signal["status_refs"]["epss"].get("value")
        if prev_epss is not None and cur_epss is not None and (float(cur_epss) - float(prev_epss)) >= 0.10:
            return True
    return False
