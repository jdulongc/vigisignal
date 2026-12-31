"""Moteur de scoring des signaux faibles VigiSignal v2 (durci post-audit S1–S11).

Corrections principales :
- S1 : l'année du CVE sert uniquement de fallback si `first_published_at` est absent/invalide.
- S2 : une donnée absente (pré-CVE, pré-NVD inconnu, pré-CERT-FR seul) ne rapporte plus de points.
- S3 : clusters relatifs (baseline médiane/MAD 90j + fenêtre lente 30j) et exclusion d'Inconnu.
- S4 : convergence comptée par organisation indépendante (`SOURCE_TO_ORG`), pas par `source_id`.
- S5 : exploitation active / SSVC active / Nuclei récent comptés comme preuve de réactivation.
- S6 : tri-état `bool | None` sur `in_kev`, `in_certfr` et `nvd_fresh` (panne de flux != signal).
- S7 : validation EPSS [0, 1], neutralisation si changement de version modèle, anti-double-comptage Δ30j/Δ7j.
- S8 : regex de surface exposée stricte avec gestion des négations + priorité vecteur CVSS `AV:N/PR:N`.
- S9 : parseur de timestamps unifié (`str | datetime`, ISO-8601, RFC 2822, fuseaux, futur > 24h rejeté).
- S10 : normalisation des clés SSVC et identifiants CWE résiliente aux `None`/casse + CWE CMS retirés.
- S11 : décroissance continue exponentielle sans falaise à 180 j, normalisation /116 et hystérésis de niveau.
"""

from __future__ import annotations

import logging
import math
import re
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Any

logger = logging.getLogger(__name__)

# Compteurs observables des anomalies d'entrée rencontrées par le scoring.
SCORING_METRICS: dict[str, int] = {
    "date_parse_failures": 0,
    "unknown_sources": 0,
    "invalid_epss": 0,
    "unknown_ssvc_keys": 0,
}

# S2 : tolère les tirets Unicode (ex. U+2011 tiret insécable, U+2013 en-dash, U+2212 minus).
CVE_TOLERANT_RE = re.compile(r"\bCVE[\-\u2010-\u2015\u2212]\d{4}[\-\u2010-\u2015\u2212]\d{4,7}\b", re.I)

# S10 : classes CWE critiques (retrait des classes CMS/routinières CWE-22, CWE-862, CWE-863).
CRITICAL_CWES: set[str] = {
    "CWE-78",   # OS Command Injection
    "CWE-77",   # Command Injection
    "CWE-89",   # SQL Injection
    "CWE-94",   # Code Injection
    "CWE-95",   # Eval Injection
    "CWE-287",  # Improper Authentication
    "CWE-288",  # Auth Bypass
    "CWE-306",  # Missing Authentication
    "CWE-434",  # Unrestricted File Upload
    "CWE-502",  # Deserialization
    "CWE-787",  # Out-of-bounds Write
    "CWE-798",  # Hard-coded Credentials
    "CWE-918",  # SSRF
    "CWE-119",  # Buffer Overflow
    "CWE-416",  # Use After Free
    "CWE-120",  # Classic Buffer Overflow
    "CWE-121",  # Stack-based Buffer Overflow
    "CWE-122",  # Heap-based Buffer Overflow
}

# S8 : termes d'impact forts uniquement ; les mots de produit nus (edge, gateway, vpn, firewall, appliance)
# exigent un co-terme d'impact (pre-auth / unauthenticated / rce / auth bypass).
EXPOSED_SURFACE_RE = re.compile(
    r"\b("
    r"remote\s+code\s+execution|"
    r"ex[eé]cution\s+de\s+code(?:\s+[àa]\s+distance|\s+arbitraire)?|"
    r"rce|"
    r"pre-?auth(?:entication)?|"
    r"pr[eé]-?auth(?:entification)?|"
    r"authentication\s+bypass|"
    r"auth\s+bypass|"
    r"contournement\s+d['’]authentification|"
    r"zero-?day|0-?day|"
    r"command\s+injection|injection\s+de\s+commandes|"
    r"ssrf|server-?side\s+request\s+forgery|"
    r"deserialization|d[eé]s[eé]rialisation|"
    r"(?:unauthenticated|sans\s+authentification)\s+(?:remote|rce|code|command|access|bypass|upload|sql|file)|"
    r"(?:pre-?auth|unauthenticated|rce)\b.{0,80}\b(?:ssl-?vpn|vpn|gateway|firewall|pare-feu|edge\s+device|appliance)"
    r")\b",
    re.I,
)

# Négations dans les 5 tokens précédant un match (sans bloquer "without authentication" / "sans authentification").
NEGATION_TOKEN_RE = re.compile(
    r"^(?:not|no|cannot|can't|doesn't|does|never|neither|unlikely|ne|pas|non|aucun|aucune)$",
    re.I,
)

EARLY_SOURCES: set[str] = {
    "zdi_upcoming",
    "oss_security",
    "cvelist_v5",
    "circl_sightings",
    "nuclei_templates",
}

# S2 : seules les sources éditeurs/PSIRT et ZDI éligibles peuvent émettre un vrai signal pré-CVE.
PRE_CVE_ELIGIBLE_SOURCES: set[str] = {
    "zdi_upcoming",
    "zdi_published",
    "fortinet_psirt",
    "paloalto_psirt",
    "cisco_psirt",
    "msrc_cvrf",
    "aws_bulletins",
    "oracle_cpu",
    "gitlab_security",
    "jenkins_security",
    "chrome_releases",
}

# S4 : table canonique source_id -> organisation indépendante.
SOURCE_TO_ORG: dict[str, str] = {
    # ANSSI / CERT-FR (1 émetteur)
    "certfr_alertes": "anssi",
    "certfr_avis": "anssi",
    "certfr_cti": "anssi",
    # Registre CVE / miroirs directs (1 émetteur)
    "cvelist_v5": "cve_registry",
    "nvd_api": "cve_registry",
    "enisa_euvd": "cve_registry",
    "circl_last": "cve_registry",
    # Distributions Linux aval (1 groupe)
    "redhat_cve": "linux_distros",
    "ubuntu_usn": "linux_distros",
    "debian_dsa": "linux_distros",
    # CERTs étatiques indépendants
    "cisa_kev": "cisa",
    "bsi_certbund": "bsi",
    "ncsc_nl": "ncsc_nl",
    "cccs_canada": "cccs",
    "ncsc_uk": "ncsc_uk",
    "jvn_japan": "jvn",
    # Éditeurs / PSIRTs
    "msrc_cvrf": "microsoft",
    "cisco_psirt": "cisco",
    "fortinet_psirt": "fortinet",
    "paloalto_psirt": "paloalto",
    "aws_bulletins": "aws",
    "oracle_cpu": "oracle",
    "linux_kernel_cve": "linux_kernel",
    "gitlab_security": "gitlab",
    "jenkins_security": "jenkins",
    "chrome_releases": "google",
    # Flux précoces / armement
    "zdi_upcoming": "zdi",
    "zdi_published": "zdi",
    "oss_security": "oss_security",
    "circl_sightings": "circl_sightings",
    "nuclei_templates": "projectdiscovery",
    "exploit_db": "exploit_db",
    "poc_in_github": "poc_github",
}

STATE_SOURCES: set[str] = {
    "certfr_alertes",
    "certfr_avis",
    "certfr_cti",
    "cisa_kev",
    "nvd_api",
    "enisa_euvd",
    "bsi_certbund",
    "ncsc_nl",
    "cccs_canada",
    "ncsc_uk",
    "jvn_japan",
    "circl_last",
}

VENDOR_SOURCES: set[str] = {
    "msrc_cvrf",
    "redhat_cve",
    "ubuntu_usn",
    "debian_dsa",
    "cisco_psirt",
    "fortinet_psirt",
    "paloalto_psirt",
    "aws_bulletins",
    "oracle_cpu",
    "linux_kernel_cve",
    "gitlab_security",
    "jenkins_security",
    "chrome_releases",
}

KNOWN_SSVC_KEYS: set[str] = {
    "exploitation",
    "automatable",
    "technical_impact",
    "mission_prevalence",
    "public_well_being_impact",
    "decision",
}

GENERIC_DISTRO_VENDORS: set[str] = {"red hat", "canonical", "debian", "ubuntu"}
IGNORED_CLUSTER_NAMES: set[str] = {"", "inconnu", "non identifié", "unknown", "n/a", "none"}

# Somme des maxima des 7 axes hors watchlist (24 + 16 + 12 + 18 + 20 + 14 + 12 = 116).
MAX_RAW_SCORE_NO_WATCHLIST = 116.0

_FRACTION_RE = re.compile(r"(\.\d{6})\d+")
_TZ_COMPACT_RE = re.compile(r"([+-]\d{2})(\d{2})$")


def reset_scoring_metrics() -> None:
    """Remet les compteurs d'anomalies à zéro (utile pour les tests/diagnostics)."""
    for k in SCORING_METRICS:
        SCORING_METRICS[k] = 0


def _round_half_up(value: float) -> int:
    return int(math.floor(value + 0.5))


def score_to_level(score: int, previous_level: str | None = None) -> str:
    """Convertit un score [0..100] en niveau (seuils recalibrés /116) avec hystérésis de 4 pts (S11)."""
    prev = (previous_level or "").strip()
    if prev == "Imminent":
        if score >= 54:
            return "Imminent"
        if score >= 40:
            return "Émergent"
        if score >= 22:
            return "Surveillance"
        return "Faible"
    if prev == "Émergent":
        if score >= 58:
            return "Imminent"
        if score >= 36:
            return "Émergent"
        if score >= 22:
            return "Surveillance"
        return "Faible"
    if prev == "Surveillance":
        if score >= 58:
            return "Imminent"
        if score >= 40:
            return "Émergent"
        if score >= 18:
            return "Surveillance"
        return "Faible"

    if score >= 58:
        return "Imminent"
    if score >= 40:
        return "Émergent"
    if score >= 22:
        return "Surveillance"
    return "Faible"


def parse_timestamp(value: str | datetime | None, *, now: datetime | None = None) -> datetime | None:
    """Parse de façon unifiée une date `str | datetime` en UTC (S9).

    Gère ISO-8601 (`Z`, `+0000`, fractions > 6 chiffres), RFC 2822 (RSS) et `YYYY-MM-DD`.
    Rejette les dates futures > 24 h et comptabilise les échecs dans `SCORING_METRICS`.
    """
    if value is None:
        return None
    ref_now = now or datetime.now(timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)
    ref_now = ref_now.astimezone(timezone.utc)

    dt: datetime | None = None
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        iso_s = s.replace("Z", "+00:00").replace("z", "+00:00")
        iso_s = _FRACTION_RE.sub(r"\1", iso_s)
        iso_s = _TZ_COMPACT_RE.sub(r"\1:\2", iso_s)
        try:
            dt = datetime.fromisoformat(iso_s)
        except Exception:
            dt = None
        if dt is None:
            try:
                dt = parsedate_to_datetime(s)
            except Exception:
                dt = None
        if dt is None:
            m = re.match(r"^(\d{4}-\d{2}-\d{2})$", s)
            if m:
                try:
                    dt = datetime.fromisoformat(m.group(1))
                except Exception:
                    dt = None
    else:
        SCORING_METRICS["date_parse_failures"] += 1
        logger.warning("Format de date non supporté : %r", type(value).__name__)
        return None

    if dt is None:
        SCORING_METRICS["date_parse_failures"] += 1
        logger.debug("Impossible de parser la date : %r", value)
        return None

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    dt = dt.astimezone(timezone.utc)

    # Tolérance de dérive d'horloge <= 24 h ; au-delà, rejeté comme date invalide.
    if dt > ref_now + timedelta(hours=24):
        SCORING_METRICS["date_parse_failures"] += 1
        logger.debug("Date future rejetée (>24h) : %s (ref=%s)", dt.isoformat(), ref_now.isoformat())
        return None
    return dt


def compute_age_days(
    cve_id: str | None,
    first_published_at: str | datetime | None,
    now: datetime | None = None,
) -> int:
    """Calcule l'âge en jours depuis `first_published_at` ; fallback année CVE uniquement si absent/invalide (S1, S9)."""
    ref_now = now or datetime.now(timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)
    ref_now = ref_now.astimezone(timezone.utc)

    dt = parse_timestamp(first_published_at, now=ref_now)
    if dt is not None:
        return max(0, (ref_now - dt).days)

    if cve_id and isinstance(cve_id, str):
        m = re.match(r"^CVE-(\d{4})-\d+", cve_id.strip().upper())
        if m:
            year = int(m.group(1))
            if year < ref_now.year:
                approx = datetime(year, 7, 1, tzinfo=timezone.utc)
                return max(0, (ref_now - approx).days)
    return 0


def _normalize_sources(sources: list[str] | None) -> tuple[set[str], set[str]]:
    """Normalise les source_id et mappe vers les organisations indépendantes (S4)."""
    norm_sources: set[str] = set()
    orgs: set[str] = set()
    for raw in sources or []:
        if not isinstance(raw, str):
            continue
        sid = raw.strip().lower()
        if not sid:
            continue
        norm_sources.add(sid)
        org = SOURCE_TO_ORG.get(sid)
        if org:
            orgs.add(org)
        else:
            SCORING_METRICS["unknown_sources"] += 1
            logger.debug("Source inconnue dans SOURCE_TO_ORG : %s", sid)
    return norm_sources, orgs


def _normalize_ssvc(ssvc: dict[str, Any] | None) -> dict[str, str]:
    """Normalise les clés et valeurs SSVC (S10)."""
    out: dict[str, str] = {}
    if not isinstance(ssvc, dict):
        return out
    for k, v in ssvc.items():
        if not isinstance(k, str) or v is None:
            continue
        nk = re.sub(r"[\s\-]+", "_", k.strip().lower())
        if nk not in KNOWN_SSVC_KEYS:
            SCORING_METRICS["unknown_ssvc_keys"] += 1
            logger.debug("Clé SSVC inconnue ignorée : %s", k)
            continue
        out[nk] = str(v).strip().lower()
    return out


def _normalize_cwes(cwes: list[Any] | None) -> list[str]:
    """Normalise une liste CWE potentiellement sale (None, '787', 'CWE 787', 'NVD-CWE-Other') (S10)."""
    out: list[str] = []
    seen: set[str] = set()
    for item in cwes or []:
        if item is None:
            continue
        s = str(item).strip().upper()
        if not s or "OTHER" in s or "NOINFO" in s:
            continue
        m = re.search(r"(\d+)", s)
        if not m:
            continue
        canon = f"CWE-{int(m.group(1))}"
        if canon not in seen:
            seen.add(canon)
            out.append(canon)
    return out


def _validate_epss_value(raw: float | None, *, name: str, lo: float, hi: float) -> float:
    if raw is None:
        return 0.0
    try:
        val = float(raw)
    except (TypeError, ValueError):
        SCORING_METRICS["invalid_epss"] += 1
        logger.warning("Valeur %s non numérique rejetée : %r", name, raw)
        return 0.0
    if math.isnan(val) or math.isinf(val) or val < lo or val > hi:
        SCORING_METRICS["invalid_epss"] += 1
        logger.warning("Valeur %s hors bornes [%s, %s] rejetée : %r", name, lo, hi, val)
        return 0.0
    return val


def _has_exposed_surface(title: str, summary: str, cvss_vector: str | None) -> tuple[bool, str | None]:
    """Détecte une surface exposée via vecteur CVSS prioritaire puis regex sans négations (S8)."""
    if cvss_vector and isinstance(cvss_vector, str):
        vec = cvss_vector.upper()
        if "AV:N" in vec and "PR:N" in vec:
            return True, "Vecteur CVSS réseau sans authentification (AV:N/PR:N)"

    text = f"{title} {summary}"
    for m in EXPOSED_SURFACE_RE.finditer(text):
        prefix = text[max(0, m.start() - 60) : m.start()]
        prev_tokens = re.findall(r"[A-Za-zÀ-ÿ']+", prefix)[-5:]
        if any(NEGATION_TOKEN_RE.match(tok) for tok in prev_tokens):
            continue
        return True, "Surface exposée / pré-auth / RCE"
    return False, None


def compute_signal_score(
    *,
    cve_id: str | None,
    title: str,
    summary: str,
    sources: list[str],
    downstream_vendors: list[str],
    in_kev: bool | None = False,
    in_certfr: bool | None = False,
    nvd_status: str | None = None,
    nvd_fresh: bool | None = None,
    cvss_score: float | None = None,
    cvss_vector: str | None = None,
    epss_score: float | None = None,
    epss_delta_7d: float | None = None,
    epss_delta_30d: float | None = None,
    epss_model_changed: bool = False,
    ssvc: dict[str, Any] | None = None,
    cwes: list[Any] | None = None,
    has_poc: bool = False,
    has_nuclei: bool = False,
    has_exploit_db: bool = False,
    has_active_exploitation: bool = False,
    circl_sighting_exploit: bool = False,
    circl_sighting_poc: bool = False,
    recent_weapon_activity: bool = False,
    recent_kev_addition: bool = False,
    root_component_name: str | None = None,
    cluster_count_7d: int = 0,
    cluster_count_30d: int = 0,
    cluster_velocity_ratio: float = 0.0,
    cluster_baseline_median_7d: float | None = None,
    cluster_baseline_mad_7d: float | None = None,
    watchlist_match: bool = False,
    first_published_at: str | datetime | None = None,
    previous_level: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Calcule le score VigiSignal v2 (0-100) durci post-audit, avec justification complète."""
    title_str = str(title or "")
    summary_str = str(summary or "")
    src_set, org_set = _normalize_sources(sources)
    ref_now = now or datetime.now(timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)
    ref_now = ref_now.astimezone(timezone.utc)

    # S1 & S9 : pas de max() forcé avec l'année du CVE quand first_published_at est valide.
    age_days = compute_age_days(cve_id, first_published_at, ref_now)

    # S6 : tri-état sur la fraîcheur des flux de référence.
    stale_feeds: list[str] = []
    if in_kev is None:
        stale_feeds.append("cisa_kev")
    if in_certfr is None:
        stale_feeds.append("certfr")
    if nvd_fresh is False:
        stale_feeds.append("nvd_api")
    data_stale = bool(stale_feeds)

    # S2 : flags pré-alerte stricts (aucune donnée absente ou panne ne fabrique un signal).
    cve_in_text = bool(CVE_TOLERANT_RE.search(f"{title_str} {summary_str}"))
    is_pre_cve = (
        cve_id is None
        and not cve_in_text
        and bool(src_set & PRE_CVE_ELIGIBLE_SOURCES)
    )
    is_pre_kev = in_kev is False
    is_pre_certfr = in_certfr is False
    nvd_stat_norm = (nvd_status or "").strip().lower()
    is_pre_nvd = (
        in_kev is not None
        and in_kev is not True
        and nvd_fresh is not False
        and nvd_stat_norm in ("received", "awaiting analysis", "undergoing analysis")
    )

    reasons: list[str] = []
    if data_stale:
        reasons.append(f"Données potentiellement obsolètes ({', '.join(stale_feeds)})")

    # 1. Accélération / pic EPSS pré-KEV (max 24 pts) — S7
    epss = _validate_epss_value(epss_score, name="epss_score", lo=0.0, hi=1.0)
    d7 = _validate_epss_value(epss_delta_7d, name="epss_delta_7d", lo=-1.0, hi=1.0)
    d30 = _validate_epss_value(epss_delta_30d, name="epss_delta_30d", lo=-1.0, hi=1.0)

    if epss_model_changed:
        d7 = 0.0
        d30 = 0.0
        reasons.append("Deltas EPSS neutralisés (changement de version du modèle)")

    epss_pts = 0
    if d7 >= 0.15:
        epss_pts += 16
        reasons.append(f"Forte accélération EPSS Δ7j (+{d7*100:.1f} pts)")
    elif d7 >= 0.05:
        epss_pts += 10
        reasons.append(f"Accélération EPSS Δ7j (+{d7*100:.1f} pts)")
    elif d7 >= 0.015:
        epss_pts += 5
        reasons.append(f"Hausse EPSS Δ7j (+{d7*100:.1f} pts)")
    # Anti-double-comptage : ne créditer Δ30j que pour la hausse ANTÉRIEURE à Δ7j.
    if (d30 - max(0.0, d7)) >= 0.15:
        epss_pts += 6
        reasons.append(f"Tendance EPSS Δ30j au-delà de Δ7j (+{d30*100:.1f} pts)")
    if is_pre_kev:
        if epss >= 0.50:
            epss_pts += 10
            reasons.append(f"EPSS très élevé hors KEV ({epss*100:.1f}%)")
        elif epss >= 0.20:
            epss_pts += 7
            reasons.append(f"EPSS élevé hors KEV ({epss*100:.1f}%)")
        elif epss >= 0.08:
            epss_pts += 4
            reasons.append(f"EPSS notable hors KEV ({epss*100:.1f}%)")
    elif in_kev is True and epss >= 0.50:
        epss_pts += 6
        reasons.append(f"EPSS très élevé (confirmé CISA KEV, {epss*100:.1f}%)")
    epss_pts = min(24, epss_pts)

    # 2. Avis pré-CVE / pré-correctif (max 12 pts) — S2
    precve_pts = 0
    if is_pre_cve:
        if "zdi_upcoming" in src_set:
            precve_pts = 12
            reasons.append("Avis ZDI pré-correctif sans CVE publiée")
        else:
            precve_pts = 10
            reasons.append("Avis PSIRT/ZDI publié avant attribution CVE")

    # 3. Convergence multi-organisations indépendantes (max 18 pts) — S4
    conv_pts = 0
    n_orgs = len(org_set)
    if n_orgs >= 4:
        conv_pts += 14
        reasons.append(f"Forte convergence ({n_orgs} organisations indépendantes)")
    elif n_orgs == 3:
        conv_pts += 10
        reasons.append("Convergence 3 organisations indépendantes")
    elif n_orgs == 2:
        conv_pts += 6
        reasons.append("Convergence 2 organisations indépendantes")
    if n_orgs >= 2 and (src_set & STATE_SOURCES) and (src_set & VENDOR_SOURCES):
        conv_pts += 4
        reasons.append("Bonus croisé État/CERT + Éditeur/PSIRT")
    non_distro_downstream = [
        v for v in (downstream_vendors or []) if isinstance(v, str) and v.strip().lower() not in GENERIC_DISTRO_VENDORS
    ]
    if len(non_distro_downstream) >= 2:
        conv_pts += 2
        reasons.append(f"Propagation aval ({len(non_distro_downstream)} éditeurs hors distros)")
    conv_pts = min(18, conv_pts)

    # 4. Armement / PoC / CISA SSVC / Sightings (max 20 pts, ANTI-DOUBLE-COMPTAGE) — S10
    ssvc_norm = _normalize_ssvc(ssvc)
    ssvc_exploit = ssvc_norm.get("exploitation", "")
    ssvc_auto = ssvc_norm.get("automatable", "")
    ssvc_impact = ssvc_norm.get("technical_impact", "")

    arm_evidence = 0
    if ssvc_exploit == "active":
        arm_evidence = max(arm_evidence, 14)
        reasons.append("SSVC : exploitation active")
    if has_active_exploitation or in_kev is True:
        arm_evidence = max(arm_evidence, 13 if has_active_exploitation else 8)
        reasons.append("Exploitation active confirmée" if has_active_exploitation else "Référencée CISA KEV")
    if circl_sighting_exploit:
        arm_evidence = max(arm_evidence, 12)
        reasons.append("CIRCL Sightings : exploitation terrain détectée")
    if has_nuclei:
        arm_evidence = max(arm_evidence, 10)
        reasons.append("Template Nuclei disponible (risque de scan de masse)")
    if ssvc_exploit == "poc":
        arm_evidence = max(arm_evidence, 9)
        reasons.append("SSVC : preuve de concept (PoC)")
    if has_exploit_db:
        arm_evidence = max(arm_evidence, 8)
        reasons.append("Exploit publié sur Exploit-DB")
    if circl_sighting_poc or has_poc:
        arm_evidence = max(arm_evidence, 7)
        if not any("PoC" in r or "Exploit" in r for r in reasons):
            reasons.append("Preuve de concept (PoC) détectée")

    arm_pts = arm_evidence
    if ssvc_auto == "yes":
        arm_pts += 4
        reasons.append("SSVC : exploitable de manière automatisée")
    if ssvc_impact == "total":
        arm_pts += 3
        reasons.append("SSVC : impact technique total")
    arm_pts = min(20, arm_pts)

    # 5. Surface exposée & classes CWE critiques (max 14 pts) — S8, S10
    surf_pts = 0
    try:
        cvss = float(cvss_score) if cvss_score is not None else 0.0
    except (TypeError, ValueError):
        cvss = 0.0
    if cvss >= 9.0:
        surf_pts += 6
        reasons.append(f"CVSS critique ({cvss:.1f})")
    elif cvss >= 7.5:
        surf_pts += 4
    norm_cwes = _normalize_cwes(cwes)
    crit_cwe_hits = [c for c in norm_cwes if c in CRITICAL_CWES]
    if crit_cwe_hits:
        surf_pts += 4
        reasons.append(f"CWE critique ({', '.join(crit_cwe_hits[:2])})")
    exposed_hit, exposed_reason = _has_exposed_surface(title_str, summary_str, cvss_vector)
    if exposed_hit:
        surf_pts += 4
        if exposed_reason:
            reasons.append(exposed_reason)
    surf_pts = min(14, surf_pts)

    # 6. Avance temporelle pré-NVD / pré-CERT-FR / sources précoces (max 16 pts) — S2, S6
    lead_pts = 0
    if is_pre_nvd:
        lead_pts += 7
        reasons.append("Signal pré-NVD (réponse Received / Awaiting Analysis)")
    early_hits = sorted(src_set & EARLY_SOURCES)
    early_pts = 0
    if early_hits:
        early_pts = 5 if any(s in ("zdi_upcoming", "oss_security", "cvelist_v5") for s in early_hits) else 3
        lead_pts += early_pts
        reasons.append(f"Source précoce détectrice ({', '.join(early_hits[:2])})")
    # S2 : pre_certfr ne constitue jamais un plancher à lui seul.
    has_other_positive = any((epss_pts > 0, arm_pts > 0, surf_pts > 0, precve_pts > 0, early_pts > 0))
    if is_pre_certfr and has_other_positive:
        lead_pts += 4
    lead_pts = min(16, lead_pts)

    # 7. Effet de loupe / anomalie relative de cluster (max 12 pts) — S3
    cluster_pts = 0
    comp_key = (root_component_name or "").strip().lower()
    if comp_key not in IGNORED_CLUSTER_NAMES or root_component_name is None:
        if cluster_baseline_median_7d is not None:
            med = max(0.0, float(cluster_baseline_median_7d))
            mad = max(1.0, float(cluster_baseline_mad_7d) if cluster_baseline_mad_7d is not None else 0.25 * med)
            z = (cluster_count_7d - med) / mad
            if z >= 5.0 and cluster_count_7d >= 3:
                cluster_pts = 8
                reasons.append(f"Rafale anormale ({cluster_count_7d}/7j vs médiane {med:.1f}, z={z:.1f})")
            elif z >= 3.0 and cluster_count_7d >= 3:
                cluster_pts = 5
                reasons.append(f"Anomalie de cluster ({cluster_count_7d}/7j vs médiane {med:.1f}, z={z:.1f})")
            if cluster_pts == 0 and cluster_count_30d >= 4 and cluster_count_7d >= 1 and ((med <= 1.0 and cluster_count_7d > med) or z >= 2.0):
                cluster_pts = 3
                reasons.append(f"Tendance lente 30j ({cluster_count_30d} signaux/30j)")
        else:
            # Sans baseline historique : mode conservateur (pas de +12 absolus sur Patch Tuesday / WordPress).
            if cluster_count_7d >= 3 and cluster_velocity_ratio >= 0.65:
                cluster_pts = 4
                reasons.append(f"Accélération de cluster ({cluster_count_7d} signaux/7j)")
            elif cluster_count_30d >= 4 and cluster_count_7d >= 1:
                cluster_pts = 3
                reasons.append(f"Tendance lente 30j ({cluster_count_30d} signaux/30j)")
    cluster_pts = min(12, cluster_pts)

    watchlist_pts = 10 if watchlist_match else 0
    if watchlist_match:
        reasons.append("Correspondance Watchlist (+10 pts)")

    # S5 : preuve de réactivation complète (inclut exploitation active, SSVC active, Nuclei récent).
    reactivation_evidence = (
        d7 >= 0.08
        or recent_weapon_activity
        or recent_kev_addition
        or circl_sighting_exploit
        or has_active_exploitation
        or ssvc_exploit == "active"
        or (has_nuclei and recent_weapon_activity)
    )

    # S11 : décroissance continue sans falaise à 180 j.
    decay_factor = 1.0
    age_decay_applied = False
    reactivated_legacy = False

    if age_days > 90:
        if reactivation_evidence:
            if age_days > 180:
                reactivated_legacy = True
                reasons.append(f"Ancienne CVE ({age_days}j) réactivée par un signal actif")
        else:
            decay_factor = max(0.25, math.exp(-(age_days - 90) / 180.0))
            if age_days > 180:
                age_decay_applied = True
            lead_pts = _round_half_up(lead_pts * decay_factor)
            conv_pts = _round_half_up(conv_pts * decay_factor)
            cluster_pts = _round_half_up(cluster_pts * decay_factor)
            epss_pts = _round_half_up(epss_pts * (0.5 + 0.5 * decay_factor))
            if age_decay_applied:
                reasons.append(f"Décroissance continue appliquée (CVE âgée de {age_days}j, facteur {decay_factor:.2f})")

    emergence_raw = epss_pts + lead_pts + precve_pts + conv_pts + cluster_pts
    intrinsic_raw = arm_pts + surf_pts

    # S11 : normalisation [0..100] hors watchlist (évite la saturation à 126).
    scaled_base = (emergence_raw + intrinsic_raw) * 100.0 / MAX_RAW_SCORE_NO_WATCHLIST
    total_float = scaled_base + watchlist_pts

    if age_days > 90 and not reactivation_evidence:
        # Plafond continu progressif : 100 à 90j -> 38 pour les vieilles CVE (>300j), strictement sous Émergent (40).
        ratio = max(0.0, min(1.0, (decay_factor - 0.30) / 0.70))
        soft_cap = 38.0 + 62.0 * ratio
        total_float = min(total_float, soft_cap)

    total = max(0, min(100, _round_half_up(total_float)))
    level = score_to_level(total, previous_level=previous_level)

    return {
        "score": total,
        "level": level,
        "emergence_score": min(100, _round_half_up(emergence_raw * 100.0 / 82.0)),
        "intrinsic_score": min(100, _round_half_up(intrinsic_raw * 100.0 / 34.0)),
        "is_pre_kev": is_pre_kev,
        "is_pre_nvd": is_pre_nvd,
        "is_pre_certfr": is_pre_certfr,
        "is_pre_cve": is_pre_cve,
        "data_stale": data_stale,
        "stale_feeds": stale_feeds,
        "age_days": age_days,
        "age_decay_applied": age_decay_applied,
        "reactivated_legacy": reactivated_legacy,
        "decay_factor": round(decay_factor, 3),
        "independent_org_count": n_orgs,
        "score_breakdown": {
            "epss": epss_pts,
            "lead_time": lead_pts,
            "pre_cve": precve_pts,
            "convergence": conv_pts,
            "weaponization": arm_pts,
            "surface_cwe": surf_pts,
            "cluster": cluster_pts,
            "watchlist": watchlist_pts,
            "total": total,
            "decay_factor": round(decay_factor, 3),
            "independent_org_count": n_orgs,
            "data_stale": data_stale,
            "stale_feeds": stale_feeds,
            "age_decay_applied": age_decay_applied,
            "reactivated_legacy": reactivated_legacy,
            "reasons": reasons,
        },
    }
