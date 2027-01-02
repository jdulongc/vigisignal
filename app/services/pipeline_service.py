"""Pipeline VigiSignal v3 en étapes pures et reproductibles (un seul `run_clock`).

Étapes :
  1. fetch        : collecte asynchrone durcie (anti-SSRF, allowed_hosts, 429 cooldown, NVD paginé, KEV complet)
  2. normalize    : observations append-only versionnées + détection de diffs d'avis éditeur + N:N sans plafond
  3. enrich       : EPSS CSV quotidien complet (+ J-7/J-30), Vulnrichment (SSVC/CNA), OSV.dev (PURL)
  4. features     : agrégation par signal sans contamination cross-CVE (bulletin != preuve spécifique)
  5. rules        : arbre de décision versionné v3 (2 dimensions, 3 files) + détection de contradictions
  6. persist      : signals_v3 (purge zombies), snapshots v3, run_manifest, résumés IA isolés optionnels
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from app.collectors.enrichment import enrich_epss, enrich_osv, enrich_vulnrichment
from app.collectors.epss_bulk import sync_epss_bulk_and_compute
from app.collectors.http_client import ResilientAsyncHttpClient
from app.collectors.parsers import (
    CVE_RE,
    parse_certfr_json_detail,
    parse_cisa_kev_catalog,
    parse_source_payload_with_errors,
)
from app.collectors.registry import build_source_meta_map, source_meta
from app.config import Settings
from app.domain.attribution import resolve_attribution
from app.domain.decision import RULES_VERSION, compute_rules_hash, evaluate_signal_v3
from app.domain.models import RawItem
from app.services.llm_summarizer import summarize_top_signals
from app.storage.v3_repository import V3Repository

logger = logging.getLogger(__name__)

_PATCH_VER_RE = re.compile(r"\b(?:fixed in|patched in|upgrade to|update to|corrig[ée] dans)\s+(?:version\s+)?v?(\d+\.\d+(?:\.\d+)*)\b", re.I)


def _parse_iso(raw: str | None) -> datetime | None:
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


_CERTFR_HOSTS = {"www.cert.ssi.gouv.fr", "cert.cyber.gouv.fr", "www.cert.cyber.gouv.fr"}


def _is_certfr_detail_url(url: str) -> bool:
    """Vérifie strictement par hôte parsé (jamais par sous-chaîne) qu'une URL est sur le CERT-FR."""
    if not url:
        return False
    p = urlparse(url)
    host = (p.hostname or "").lower().rstrip(".")
    return p.scheme.lower() == "https" and host in _CERTFR_HOSTS and bool(p.path and p.path != "/")


def _build_nvd_url(base_url: str, days_back: int, results_per_page: int, run_clock: datetime, start_index: int = 0) -> str:
    start = (run_clock - timedelta(days=days_back)).strftime("%Y-%m-%dT%H:%M:%S.000")
    end = run_clock.strftime("%Y-%m-%dT%H:%M:%S.000")
    p = urlparse(base_url)
    q = dict(parse_qsl(p.query))
    q.update(
        {
            "lastModStartDate": start,
            "lastModEndDate": end,
            "resultsPerPage": str(results_per_page),
            "startIndex": str(start_index),
        }
    )
    return urlunparse(p._replace(query=urlencode(q)))


def _detect_cvss_contradictions(obs_list: list[dict[str, Any]], source_meta_map: dict[str, dict[str, Any]]) -> list[dict[str, str]]:
    """Détecte les écarts CVSS ≥ 1.5 entre NVD et un PSIRT éditeur."""
    nvd_scores: list[float] = []
    vendor_scores: list[tuple[str, float]] = []
    for o in obs_list:
        sc = o.get("cvss_score")
        if sc is None:
            continue
        sid = str(o["source_id"])
        if sid == "nvd_api":
            nvd_scores.append(float(sc))
        elif (source_meta_map.get(sid) or {}).get("role") == "primary":
            org = (source_meta_map.get(sid) or {}).get("org") or sid
            vendor_scores.append((org, float(sc)))
    if not nvd_scores or not vendor_scores:
        return []
    nvd_v = max(nvd_scores)
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for org, vs in vendor_scores:
        if abs(nvd_v - vs) >= 1.5 and org not in seen:
            seen.add(org)
            out.append({"type": "cvss", "detail": f"NVD CVSS {nvd_v:.1f} vs {org} {vs:.1f}"})
    return out[:3]


def _extract_patch_info(obs_list: list[dict[str, Any]]) -> tuple[str, str | None]:
    for o in obs_list:
        txt = f"{o.get('title') or ''} {o.get('summary') or ''}"
        m = _PATCH_VER_RE.search(txt)
        if m:
            return "available", m.group(1)
    return "unknown", None


def _compute_reference_freshness(
    repo: V3Repository,
    sources: list[dict[str, Any]],
    run_clock: datetime,
    stale_hours: int,
) -> dict[str, str]:
    """Retourne la fraîcheur par flux de référence (`kev`, `nvd`, `certfr`, `epss`): 'ok' | 'stale'."""
    last_ok_map = repo.get_last_success_map()
    cutoff = run_clock - timedelta(hours=stale_hours)
    by_ref: dict[str, list[datetime]] = defaultdict(list)
    for s in sources:
        if not s.get("enabled", True):
            continue
        rf = source_meta(s).get("reference_feed")
        if not rf:
            continue
        ts = _parse_iso(last_ok_map.get(s["source_id"]))
        if ts:
            by_ref[rf].append(ts)
    out: dict[str, str] = {}
    for rf in ("kev", "nvd", "certfr", "epss"):
        dts = by_ref.get(rf) or []
        out[rf] = "ok" if (dts and max(dts) >= cutoff) else "stale"
    return out


def _group_observations_to_signals(observations: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Regroupe les observations en N:N vers chaque CVE (SANS plafond à 5) ou clé pré-CVE."""
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for o in observations:
        cves = sorted({str(c).upper() for c in (o.get("cve_ids") or []) if CVE_RE.fullmatch(str(c))})
        if cves:
            for c in cves:
                groups[c].append(o)
        else:
            key = f"ADVISORY:{o['source_id']}:{o['external_id']}"
            groups[key].append(o)
    return groups


def _pick_best_title_summary(sig_key: str, obs_list: list[dict[str, Any]], source_meta_map: dict[str, dict[str, Any]]) -> tuple[str, str]:
    """Privilégie les observations mono-CVE (`scope == 'single_cve'`) et sources primaires/référence."""
    def _rank(o: dict[str, Any]) -> tuple[int, int, int]:
        scope_score = 3 if o.get("scope") == "single_cve" else (2 if o.get("scope") == "pre_cve" else 1)
        role = (source_meta_map.get(o["source_id"]) or {}).get("role") or "relay"
        role_score = 3 if role == "primary" else (2 if role == "reference" else 1)
        has_sum = 1 if len((o.get("summary") or "").strip()) >= 25 else 0
        return (scope_score, role_score, has_sum)

    ordered = sorted(obs_list, key=_rank, reverse=True)
    best = ordered[0]
    title = str(best.get("title") or sig_key)
    summary = str(best.get("summary") or "")
    return title, summary


def build_signal_features_v3(
    *,
    sig_key: str,
    obs_list: list[dict[str, Any]],
    source_meta_map: dict[str, dict[str, Any]],
    kev_map: dict[str, dict[str, Any]],
    certfr_map: dict[str, dict[str, Any]],
    epss_map: dict[str, dict[str, Any]],
    vulnrich_map: dict[str, dict[str, Any]],
    osv_map: dict[str, dict[str, Any]],
    ref_freshness: dict[str, str],
    epss_model_shifted: bool,
    watchlist: list[dict[str, Any]],
    run_clock: datetime,
) -> dict[str, Any]:
    """Étape pure : transforme un groupe d'observations + enrichissements en features datées."""
    is_cve = bool(CVE_RE.fullmatch(sig_key))
    cve_id = sig_key if is_cve else None
    title, summary = _pick_best_title_summary(sig_key, obs_list, source_meta_map)

    sources = sorted({str(o["source_id"]) for o in obs_list})
    orgs_all: set[str] = set()
    primary_orgs: set[str] = set()
    primary_orgs_72h: set[str] = set()
    reliability_by_org: dict[str, float] = {}

    cut_72h = run_clock - timedelta(hours=72)
    cut_14d = run_clock - timedelta(days=14)

    cvss_score: float | None = None
    cvss_vector: str | None = None
    cwes: list[str] = []
    cpes: list[str] = []
    purls: list[str] = []
    nvd_status: str | None = None
    first_pub_dt: datetime | None = None
    first_seen_dt: datetime | None = None
    last_seen_dt: datetime | None = None

    active_exploitation_source: str | None = None
    exploitation_evidence_ids: list[str] = []
    has_verified_poc = False
    poc_source: str | None = None
    has_hint_poc = False
    has_nuclei_added = False
    has_zdi = False
    has_zdi_upcoming = False
    advisory_diff_exploited = False
    advisory_modified_diff: str | None = None
    has_fresh_activity = False

    for o in sorted(obs_list, key=lambda x: (str(x.get("published_at") or ""), str(x.get("observed_at") or ""))):
        sid = str(o["source_id"])
        meta = source_meta_map.get(sid) or {"org": sid, "role": "relay", "reliability": 1.0}
        org = meta["org"]
        role = meta["role"]
        rel = float(meta.get("reliability") or 1.0)
        orgs_all.add(org)
        if rel > reliability_by_org.get(org, 0.0):
            reliability_by_org[org] = rel
        if role == "primary":
            primary_orgs.add(org)

        pub_dt = _parse_iso(o.get("published_at"))
        obs_dt = _parse_iso(o.get("observed_at"))
        if pub_dt and (first_pub_dt is None or pub_dt < first_pub_dt):
            first_pub_dt = pub_dt
        if obs_dt:
            if first_seen_dt is None or obs_dt < first_seen_dt:
                first_seen_dt = obs_dt
            if last_seen_dt is None or obs_dt > last_seen_dt:
                last_seen_dt = obs_dt
            if obs_dt >= cut_72h and role == "primary":
                primary_orgs_72h.add(org)

        # Ignorer les flags d'exploitation/PoC issus d'un bulletin multi-CVE (anti-contamination #4 !)
        is_specific = o.get("scope") in ("single_cve", "pre_cve")
        sflags = o.get("structured_flags") or {}
        tags = set(o.get("tags") or [])

        if is_specific:
            if sflags.get("active_exploitation") and not active_exploitation_source:
                active_exploitation_source = str(sflags.get("exploitation_source") or sid)
                exploitation_evidence_ids.append(f"obs_{o.get('obs_id', sid)}")
            if sflags.get("poc_credibility") == "verified":
                has_verified_poc = True
                poc_source = poc_source or str(sflags.get("poc_source") or sid)
                exploitation_evidence_ids.append(f"obs_{o.get('obs_id', sid)}")
                if obs_dt and obs_dt >= cut_14d:
                    has_fresh_activity = True
            elif sflags.get("poc_credibility") == "hint":
                has_hint_poc = True
            if sflags.get("nuclei_added") or "nuclei_added" in tags:
                has_nuclei_added = True
                has_verified_poc = True
                poc_source = poc_source or "nuclei_templates"
                if (pub_dt and pub_dt >= cut_14d) or (obs_dt and obs_dt >= cut_14d):
                    has_fresh_activity = True
            if "zdi" in tags or "zdi_published" in tags or "zdi_upcoming" in tags:
                has_zdi = True
                if "zdi_upcoming" in tags:
                    has_zdi_upcoming = True
                if (pub_dt and pub_dt >= cut_14d) or (obs_dt and obs_dt >= cut_14d):
                    has_fresh_activity = True
            if o.get("diff_summary"):
                ds_low = str(o["diff_summary"]).lower()
                advisory_modified_diff = str(o["diff_summary"])
                if any(k in ds_low for k in ("exploited", "in the wild", "exploitation active", "flag exploitation")):
                    advisory_diff_exploited = True
                    has_fresh_activity = True
                    exploitation_evidence_ids.append(f"obs_{o.get('obs_id', sid)}")

        if o.get("cvss_score") is not None:
            val = float(o["cvss_score"])
            if cvss_score is None or (is_specific and val >= cvss_score):
                cvss_score = val
                if o.get("cvss_vector"):
                    cvss_vector = str(o["cvss_vector"])
        elif o.get("cvss_vector") and not cvss_vector:
            cvss_vector = str(o["cvss_vector"])

        for c in o.get("cwes") or []:
            if c and c not in cwes:
                cwes.append(str(c).upper())
        if is_specific:
            for cp in o.get("cpes") or []:
                if cp and cp not in cpes:
                    cpes.append(str(cp))
            for pu in o.get("purls") or []:
                if pu and pu not in purls:
                    purls.append(str(pu))

    # Enrichissements externes
    vr = vulnrich_map.get(cve_id) if cve_id else None
    ssvc: dict[str, str] = {}
    cna_vendor = None
    cna_product = None
    if vr:
        ssvc = dict(vr.get("ssvc") or {})
        cna_vendor = vr.get("cna_vendor")
        cna_product = vr.get("cna_product")
        if vr.get("cvss_score") is not None and (cvss_score is None or float(vr["cvss_score"]) > cvss_score):
            cvss_score = float(vr["cvss_score"])
            cvss_vector = vr.get("cvss_vector") or cvss_vector
        for cp in vr.get("cpes") or []:
            if cp not in cpes:
                cpes.append(cp)
        for cw in vr.get("cwes") or []:
            if cw not in cwes:
                cwes.append(cw)
        if vr.get("date_published"):
            dp = _parse_iso(vr["date_published"])
            if dp and (first_pub_dt is None or dp < first_pub_dt):
                first_pub_dt = dp

    osv = osv_map.get(cve_id) if cve_id else None
    if osv:
        for pu in osv.get("purls") or []:
            if pu not in purls:
                purls.append(pu)

    # États tri-état des catalogues de référence (constat #1 et 3.4)
    kev_row = kev_map.get(cve_id) if cve_id else None
    if kev_row:
        kev_state = "yes"
        kev_date = kev_row.get("date_added")
        if not active_exploitation_source:
            active_exploitation_source = "cisa_kev"
        exploitation_evidence_ids.append(f"kev:{cve_id}")
    elif ref_freshness.get("kev") == "ok" and is_cve:
        kev_state = "no"
        kev_date = None
    else:
        kev_state = "unknown"
        kev_date = None

    certfr_row = certfr_map.get(cve_id) if cve_id else None
    if certfr_row:
        certfr_state = "yes"
        certfr_url = certfr_row.get("url")
        if certfr_row.get("feed_type") == "alert" and not active_exploitation_source:
            active_exploitation_source = "certfr_alerte"
            exploitation_evidence_ids.append(f"certfr:{certfr_row.get('ref_id')}")
    elif ref_freshness.get("certfr") == "ok" and is_cve:
        certfr_state = "no"
        certfr_url = None
    else:
        certfr_state = "unknown"
        certfr_url = None

    if "nvd_api" in sources:
        nvd_state = "present"
    elif ref_freshness.get("nvd") == "ok" and is_cve:
        nvd_state = "absent"
    else:
        nvd_state = "unknown"

    # EPSS depuis l'historique local
    em = (epss_map.get(cve_id) if cve_id else None) or {}
    epss_state = em.get("epss_state") or "not_fetched"
    epss_val = em.get("epss_value")
    d7 = em.get("epss_delta_7d")
    d30 = em.get("epss_delta_30d")
    if d7 is not None and d7 >= 0.05 and not epss_model_shifted:
        has_fresh_activity = True

    # Âge exact depuis la date de publication valide (JAMAIS dérivé en max() de l'année CVE — audit S1)
    age_days: int | None = None
    if first_pub_dt is not None:
        age_days = max(0, (run_clock - first_pub_dt).days)

    # Attribution composant racine vs aval (audit A1-A6)
    attr_items = [
        {
            "source_id": o["source_id"],
            "external_id": o["external_id"],
            "title": o["title"],
            "summary": o["summary"],
            "url": o["url"],
            "published_at": o.get("published_at") or o.get("observed_at"),
            "vendor_hint": o.get("vendor_hint"),
            "product_hint": o.get("product_hint"),
        }
        for o in obs_list
    ]
    attr = resolve_attribution(
        title=title,
        summary=summary,
        items=attr_items,
        cpes=cpes,
        purls=purls,
        cna_vendor=cna_vendor,
        cna_product=cna_product,
    )

    contradictions = _detect_cvss_contradictions(obs_list, source_meta_map)
    patch_state, patch_version = _extract_patch_info(obs_list)

    # Watchlist (thèmes d'intérêt optionnels — ne filtre pas la veille globale)
    wl_hay = f"{sig_key} {title} {attr.root_vendor} {attr.root_product}".lower()
    watchlist_match = False
    for w in watchlist:
        pat = str(w.get("pattern") or "").strip().lower()
        if not pat:
            continue
        if w.get("kind") == "cve" and pat == sig_key.lower():
            watchlist_match = True
            break
        if re.search(rf"\b{re.escape(pat)}\b", wl_hay):
            watchlist_match = True
            break

    return {
        "signal_key": sig_key,
        "cve_id": cve_id,
        "is_pre_cve": not is_cve,
        "title": title,
        "title_plain": title,
        "summary": summary,
        "sources": sources,
        "orgs_count": len(orgs_all),
        "primary_orgs_count": len(primary_orgs),
        "primary_orgs_72h": len(primary_orgs_72h),
        "reliability_sum": round(sum(reliability_by_org.values()), 2),
        "contradictions": contradictions,
        "kev_state": kev_state,
        "kev_date": kev_date,
        "certfr_state": certfr_state,
        "certfr_url": certfr_url,
        "nvd_state": nvd_state,
        "nvd_status": nvd_status,
        "epss_value": epss_val,
        "epss_percentile": em.get("epss_percentile"),
        "epss_delta_7d": d7,
        "epss_delta_30d": d30,
        "epss_as_of": em.get("epss_as_of"),
        "epss_state": epss_state,
        "epss_series": em.get("epss_series") or [],
        "epss_model_shifted": epss_model_shifted or bool(em.get("model_changed")),
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
        "cwes": cwes[:10],
        "ssvc": ssvc,
        "active_exploitation_source": active_exploitation_source,
        "exploitation_evidence_ids": list(dict.fromkeys(exploitation_evidence_ids)),
        "has_verified_poc": has_verified_poc,
        "poc_source": poc_source,
        "has_hint_poc": has_hint_poc,
        "has_nuclei_added": has_nuclei_added,
        "has_zdi": has_zdi,
        "has_zdi_upcoming": has_zdi_upcoming,
        "advisory_diff_exploited": advisory_diff_exploited,
        "advisory_modified_diff": advisory_modified_diff,
        "has_fresh_activity": has_fresh_activity,
        "patch_state": patch_state,
        "patch_version": patch_version,
        "age_days": age_days,
        "root_vendor": attr.root_vendor,
        "root_product": attr.root_product,
        "root_cpe": attr.root_cpe,
        "root_purl": attr.root_purl,
        "attribution_source": attr.attribution_source,
        "downstream_vendors": attr.downstream_vendors,
        "watchlist_match": watchlist_match,
        "observation_from": first_pub_dt.strftime("%Y-%m-%d") if first_pub_dt else (first_seen_dt.strftime("%Y-%m-%d") if first_seen_dt else None),
        "observation_to": last_seen_dt.strftime("%Y-%m-%d") if last_seen_dt else None,
        "first_published_at": first_pub_dt.isoformat() if first_pub_dt else None,
        "first_seen_at": first_seen_dt.isoformat() if first_seen_dt else run_clock.isoformat(),
        "last_seen_at": last_seen_dt.isoformat() if last_seen_dt else run_clock.isoformat(),
    }


class PipelineService:
    """Orchestrateur asynchrone VigiSignal v3 (collecte + replay reproductible)."""

    def __init__(self, settings: Settings, repo: V3Repository) -> None:
        self.settings = settings
        self.repo = repo

    async def _fetch_single_source(
        self,
        client: ResilientAsyncHttpClient,
        source: dict[str, Any],
        run_clock: datetime,
        force_refresh: bool,
    ) -> tuple[dict[str, Any], list[RawItem], dict[str, Any]]:
        sid = source["source_id"]
        meta = source_meta(source)
        allowed_hosts = meta["allowed_hosts"] or None
        cfg = source.get("config") or {}
        started_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        avg_7d = self.repo.get_source_avg_items_7d(sid, run_clock)
        extra_meta: dict[str, Any] = {}

        if source["parser"] == "nvd_api":
            headers = {"apiKey": self.settings.nvd_api_key} if self.settings.nvd_api_key else None
            days_back = int(cfg.get("days_back", 7))
            rpp = int(cfg.get("results_per_page", 200))
            max_pages = int(cfg.get("max_pages", self.settings.nvd_max_pages))
            all_items: list[RawItem] = []
            parse_errors = 0
            last_status = None
            last_err = None
            cached_any = False
            rate_limited = False
            dur = 0
            phash = None
            for page in range(max_pages):
                url = _build_nvd_url(source["url"], days_back, rpp, run_clock, start_index=page * rpp)
                res = await client.fetch(
                    source_id=sid,
                    url=url,
                    cache_key=f"src:{sid}:p{page}",
                    ttl_seconds=int(source.get("ttl_seconds", 1800)),
                    timeout_seconds=float(source.get("timeout_seconds", 25)),
                    headers=headers,
                    force_refresh=force_refresh,
                    allowed_hosts=allowed_hosts,
                )
                dur += res.duration_ms
                last_status = res.status_code
                phash = res.content_hash or phash
                if res.cached_304 or res.cached_ttl:
                    cached_any = True
                if res.rate_limited:
                    rate_limited = True
                    last_err = res.error
                    break
                if not res.ok or not res.text:
                    last_err = res.error
                    break
                page_items, pe, perr = parse_source_payload_with_errors(source, res.text)
                parse_errors += pe
                if perr:
                    last_err = perr
                    break
                all_items.extend(page_items)
                if len(page_items) < rpp:
                    break
            status = "rate_limited" if rate_limited and not all_items else ("ok" if all_items or (cached_any and not last_err) else "error")
            if status == "ok" and avg_7d and avg_7d >= 5 and len(all_items) < avg_7d * 0.2 and not cached_any:
                status = "degraded"
            return (
                {
                    "source_id": sid,
                    "status": status,
                    "http_status": last_status,
                    "cached_304": cached_any and not all_items,
                    "rate_limited": rate_limited,
                    "items_fetched": len(all_items),
                    "parse_errors": parse_errors,
                    "avg_items_7d": avg_7d,
                    "payload_hash": phash,
                    "duration_ms": dur,
                    "error": last_err,
                    "started_at": started_iso,
                    "finished_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
                },
                all_items,
                extra_meta,
            )

        if source["parser"] == "msrc_cvrf":
            res_idx = await client.fetch(
                source_id=sid,
                url=source["url"],
                cache_key=f"src:{sid}:updates",
                ttl_seconds=int(source.get("ttl_seconds", 21600)),
                timeout_seconds=float(source.get("timeout_seconds", 30)),
                force_refresh=force_refresh,
                allowed_hosts=allowed_hosts,
            )
            if not res_idx.ok or not res_idx.text:
                return (
                    {
                        "source_id": sid,
                        "status": "rate_limited" if res_idx.rate_limited else ("circuit_open" if res_idx.skipped_circuit_open else "error"),
                        "http_status": res_idx.status_code,
                        "cached_304": False,
                        "rate_limited": res_idx.rate_limited,
                        "items_fetched": 0,
                        "parse_errors": 0,
                        "avg_items_7d": avg_7d,
                        "payload_hash": res_idx.content_hash,
                        "duration_ms": res_idx.duration_ms,
                        "error": res_idx.error,
                        "started_at": started_iso,
                        "finished_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
                    },
                    [],
                    extra_meta,
                )
            try:
                updates = (json.loads(res_idx.text).get("value") or [])
                updates.sort(key=lambda u: str(u.get("CurrentReleaseDate") or ""), reverse=True)
                latest = updates[0] if updates else None
                cvrf_url = str(latest.get("CvrfUrl") or "") if isinstance(latest, dict) else ""
                rel_date = str(latest.get("CurrentReleaseDate") or "") if isinstance(latest, dict) else ""
                uid = str(latest.get("ID") or "") if isinstance(latest, dict) else ""
            except Exception as exc:
                return (
                    {
                        "source_id": sid,
                        "status": "error",
                        "http_status": res_idx.status_code,
                        "cached_304": False,
                        "rate_limited": False,
                        "items_fetched": 0,
                        "parse_errors": 1,
                        "avg_items_7d": avg_7d,
                        "payload_hash": res_idx.content_hash,
                        "duration_ms": res_idx.duration_ms,
                        "error": f"parse_error: {exc}",
                        "started_at": started_iso,
                        "finished_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
                    },
                    [],
                    extra_meta,
                )
            if not cvrf_url:
                return (
                    {
                        "source_id": sid,
                        "status": "ok",
                        "http_status": res_idx.status_code,
                        "cached_304": res_idx.cached_304 or res_idx.cached_ttl,
                        "rate_limited": False,
                        "items_fetched": 0,
                        "parse_errors": 0,
                        "avg_items_7d": avg_7d,
                        "payload_hash": res_idx.content_hash,
                        "duration_ms": res_idx.duration_ms,
                        "error": None,
                        "started_at": started_iso,
                        "finished_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
                    },
                    [],
                    extra_meta,
                )
            res_doc = await client.fetch(
                source_id=sid,
                url=cvrf_url,
                cache_key=f"src:{sid}:doc:{uid}:{rel_date[:10]}",
                ttl_seconds=86400 * 7,
                timeout_seconds=35.0,
                headers={"Accept": "application/json"},
                force_refresh=force_refresh,
                allowed_hosts=allowed_hosts,
            )
            if not res_doc.ok or not res_doc.text:
                return (
                    {
                        "source_id": sid,
                        "status": "rate_limited" if res_doc.rate_limited else "error",
                        "http_status": res_doc.status_code,
                        "cached_304": False,
                        "rate_limited": res_doc.rate_limited,
                        "items_fetched": 0,
                        "parse_errors": 0,
                        "avg_items_7d": avg_7d,
                        "payload_hash": res_doc.content_hash,
                        "duration_ms": res_idx.duration_ms + res_doc.duration_ms,
                        "error": res_doc.error,
                        "started_at": started_iso,
                        "finished_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
                    },
                    [],
                    extra_meta,
                )
            items, pe, perr = parse_source_payload_with_errors(source, res_doc.text)
            status = "error" if pe else "ok"
            return (
                {
                    "source_id": sid,
                    "status": status,
                    "http_status": res_doc.status_code,
                    "cached_304": res_doc.cached_304 or res_doc.cached_ttl,
                    "rate_limited": False,
                    "items_fetched": len(items),
                    "parse_errors": pe,
                    "avg_items_7d": avg_7d,
                    "payload_hash": res_doc.content_hash,
                    "duration_ms": res_idx.duration_ms + res_doc.duration_ms,
                    "error": perr,
                    "started_at": started_iso,
                    "finished_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
                },
                items,
                extra_meta,
            )

        # Sources multi-URLs (ENISA EUVD) ou flux standard
        urls = [source["url"]] + list(cfg.get("extra_urls") or [])
        all_items = []
        total_dur = 0
        parse_errors = 0
        last_err = None
        last_status = None
        any_ok = False
        all_cached = True
        rate_limited = False
        phash = None
        headers = None
        if "github.com" in (allowed_hosts or []) and self.settings.github_token:
            headers = {"Authorization": f"Bearer {self.settings.github_token}"}

        for idx, url in enumerate(urls):
            sub_source = dict(source)
            sub_cfg = dict(cfg)
            if "exploitedvulnerabilities" in url:
                sub_cfg["exploited_feed"] = True
            sub_source["config"] = sub_cfg
            res = await client.fetch(
                source_id=sid,
                url=url,
                cache_key=f"src:{sid}:{idx}",
                ttl_seconds=int(source.get("ttl_seconds", 900)),
                timeout_seconds=float(source.get("timeout_seconds", 18)),
                headers=headers,
                force_refresh=force_refresh,
                allowed_hosts=allowed_hosts,
            )
            total_dur += res.duration_ms
            last_status = res.status_code
            phash = res.content_hash or phash
            if res.rate_limited:
                rate_limited = True
            if not (res.cached_304 or res.cached_ttl):
                all_cached = False
            if res.ok and res.text:
                any_ok = True
                if source["parser"] == "cisa_kev" and idx == 0:
                    try:
                        extra_meta["kev_catalog"] = parse_cisa_kev_catalog(res.text)
                    except Exception as exc:
                        logger.warning("KEV full catalog parse error: %s", exc)
                        parse_errors += 1
                parsed, pe, perr = parse_source_payload_with_errors(sub_source, res.text)
                parse_errors += pe
                if perr:
                    last_err = perr
                all_items.extend(parsed)
            elif res.error:
                last_err = res.error

        # Enrichissement ANSSI /json/ (vérification stricte par hôte exact !)
        if cfg.get("enrich_json") and all_items:
            sem_items = all_items[: self.settings.certfr_enrich_top]

            async def _enrich_certfr(it: RawItem) -> None:
                if not _is_certfr_detail_url(it.url):
                    return
                jurl = it.url.rstrip("/") + "/json/"
                jr = await client.fetch(
                    source_id=sid,
                    url=jurl,
                    cache_key=f"certfr_json:{it.external_id}",
                    ttl_seconds=86400,
                    timeout_seconds=10.0,
                    allowed_hosts=["www.cert.ssi.gouv.fr", "cert.cyber.gouv.fr", "www.cert.cyber.gouv.fr"],
                    respect_circuit_breaker=False,
                )
                if jr.ok and jr.text:
                    detail = parse_certfr_json_detail(jr.text)
                    merged = list(dict.fromkeys(it.cve_ids + (detail.get("cves") or [])))
                    it.cve_ids = merged
                    if detail.get("summary"):
                        it.summary = detail["summary"][:1500]
                    if detail.get("published_at") and not it.published_at:
                        it.published_at = detail["published_at"]

            await asyncio.gather(*[_enrich_certfr(it) for it in sem_items])

        if cfg.get("is_certfr") and all_items:
            feed_type = str(cfg.get("severity_hint") or "advisory")
            cert_entries = []
            for it in all_items:
                for c in it.cve_ids:
                    cert_entries.append(
                        {
                            "cve_id": c,
                            "ref_id": it.external_id,
                            "feed_type": feed_type,
                            "title": it.title,
                            "url": it.url,
                            "published_at": it.published_at,
                        }
                    )
            extra_meta["certfr_catalog"] = cert_entries

        if not any_ok:
            status = "rate_limited" if rate_limited else ("circuit_open" if (last_err or "").startswith("Circuit breaker") else "error")
        elif parse_errors > 0 and not all_items:
            status = "degraded"
        elif avg_7d and avg_7d >= 5 and len(all_items) < avg_7d * 0.2 and not all_cached:
            status = "degraded"
        else:
            status = "ok"

        return (
            {
                "source_id": sid,
                "status": status,
                "http_status": last_status,
                "cached_304": any_ok and all_cached,
                "rate_limited": rate_limited,
                "items_fetched": len(all_items),
                "parse_errors": parse_errors,
                "avg_items_7d": avg_7d,
                "payload_hash": phash,
                "duration_ms": total_dur,
                "error": last_err if status != "ok" else None,
                "started_at": started_iso,
                "finished_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            },
            all_items,
            extra_meta,
        )

    async def run_collection(
        self,
        *,
        force_refresh: bool = False,
        run_clock: datetime | None = None,
        skip_llm: bool = False,
    ) -> dict[str, Any]:
        started = asyncio.get_running_loop().time()
        clock = (run_clock or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
        clock_iso = clock.isoformat()
        run_id = f"run-{clock.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}"
        rules_hash = compute_rules_hash(self.settings.sources_yaml)

        all_sources = self.repo.list_sources()
        source_meta_map = build_source_meta_map(all_sources)
        enabled_feed_sources = [s for s in all_sources if s.get("enabled", True) and s["category"] != "enrichment"]

        health_rows: list[dict[str, Any]] = []
        raw_items_all: list[RawItem] = []
        kev_catalog_entries: list[dict[str, Any]] = []
        certfr_catalog_entries: list[dict[str, Any]] = []

        async with ResilientAsyncHttpClient(self.settings, self.repo) as client:
            tasks = [self._fetch_single_source(client, s, clock, force_refresh) for s in enabled_feed_sources]
            results = await asyncio.gather(*tasks, return_exceptions=True)

            for src, res in zip(enabled_feed_sources, results):
                if isinstance(res, Exception):
                    health_rows.append(
                        {
                            "source_id": src["source_id"],
                            "status": "error",
                            "http_status": None,
                            "cached_304": False,
                            "rate_limited": False,
                            "items_fetched": 0,
                            "parse_errors": 0,
                            "avg_items_7d": None,
                            "payload_hash": None,
                            "duration_ms": 0,
                            "error": f"{type(res).__name__}: {str(res)[:180]}",
                            "started_at": clock_iso,
                            "finished_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
                        }
                    )
                    continue
                hrow, items, emeta = res
                health_rows.append(hrow)
                raw_items_all.extend(items)
                if emeta.get("kev_catalog"):
                    kev_catalog_entries.extend(emeta["kev_catalog"])
                if emeta.get("certfr_catalog"):
                    certfr_catalog_entries.extend(emeta["certfr_catalog"])

            # 1. Mettre à jour les catalogues complets KEV & CERT-FR
            if kev_catalog_entries:
                self.repo.replace_kev_catalog(kev_catalog_entries, clock_iso)
            if certfr_catalog_entries:
                self.repo.upsert_certfr_catalog(certfr_catalog_entries, clock_iso)

            # 2. Enregistrer les observations append-only (N:N sans plafond)
            obs_stats = self.repo.record_observations(
                run_id, [it.to_dict() for it in raw_items_all], observed_at=clock_iso
            )

            # 3. Charger la fenêtre active (un seul `clock`) et regrouper N:N
            active_obs = self.repo.load_latest_observations_window(self.settings.active_window_days, clock)
            grouped = _group_observations_to_signals(active_obs)
            all_cve_ids = sorted(k for k in grouped.keys() if CVE_RE.fullmatch(k))

            # 4. Enrichissement EPSS complet via CSV quotidien (+ J-7/J-30) pour TOUTES les CVE actives
            epss_map, epss_info = await sync_epss_bulk_and_compute(
                client,
                self.repo,
                all_cve_ids,
                bulk_url=self.settings.epss_bulk_url,
                history_base_url=self.settings.epss_history_base_url,
                allowed_hosts=["epss.empiricalsecurity.com", "api.first.org"],
                run_date=clock.date(),
                force_refresh=force_refresh,
            )
            if epss_info["status"] != "ok" and not epss_map:
                # Fallback API FIRST.org par lots si le CSV bulk est indisponible
                api_epss, _cnt, any_ok = await enrich_epss(client, all_cve_ids, force_refresh=force_refresh)
                if any_ok:
                    for cve, em in api_epss.items():
                        epss_map[cve] = {
                            "epss_value": em["epss_score"],
                            "epss_percentile": em["epss_percentile"],
                            "epss_delta_7d": em["epss_delta_7d"],
                            "epss_delta_30d": em["epss_delta_30d"],
                            "epss_as_of": clock.date().isoformat(),
                            "epss_state": "ok",
                            "epss_series": em["epss_series"],
                            "model_version": em.get("model_version"),
                            "model_changed": False,
                        }
                    epss_info["status"] = "ok"
                    epss_info["mode"] = "api_fallback"

            health_rows.append(
                {
                    "source_id": "first_epss",
                    "status": "ok" if epss_info["status"] == "ok" else ("rate_limited" if epss_info["rate_limited"] else "degraded"),
                    "http_status": 200 if epss_info["status"] == "ok" else (429 if epss_info["rate_limited"] else None),
                    "cached_304": epss_info["rows_saved"] == 0 and epss_info["status"] == "ok",
                    "rate_limited": epss_info["rate_limited"],
                    "items_fetched": len(epss_map),
                    "parse_errors": 1 if (epss_info.get("error") or "").startswith("parse_error") else 0,
                    "avg_items_7d": None,
                    "payload_hash": None,
                    "duration_ms": 0,
                    "error": epss_info.get("error"),
                    "started_at": clock_iso,
                    "finished_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
                }
            )

            # 5. Enrichissement ciblé Vulnrichment & OSV (sur CVE ayant une preuve ou EPSS notable, plus fraîches)
            priority_cves = sorted(
                all_cve_ids,
                key=lambda c: (
                    1 if (epss_map.get(c, {}).get("epss_delta_7d") or 0.0) >= 0.05 else 0,
                    1 if (epss_map.get(c, {}).get("epss_value") or 0.0) >= 0.15 else 0,
                    1 if any(o.get("scope") == "single_cve" and (o.get("structured_flags") or {}).get("poc_credibility") == "verified" for o in grouped[c]) else 0,
                    sum(1 for o in grouped[c] if (source_meta_map.get(o["source_id"]) or {}).get("role") == "primary"),
                    max((str(o.get("observed_at") or "") for o in grouped[c]), default=""),
                ),
                reverse=True,
            )[: self.settings.enrich_max_cves]

            vr_task = enrich_vulnrichment(client, priority_cves, force_refresh=force_refresh)
            osv_task = enrich_osv(client, priority_cves[:50], force_refresh=force_refresh)
            (vr_map, vr_cnt, vr_cached, vr_stats), (osv_map, osv_cnt, osv_cached, osv_stats) = await asyncio.gather(vr_task, osv_task)

            health_rows.append(
                {
                    "source_id": "cve_vulnrichment",
                    "status": "degraded" if (vr_stats["parse_errors"] > 0 or vr_stats["fetch_errors"] > max(5, len(priority_cves) // 2)) else "ok",
                    "http_status": 200 if vr_cnt else None,
                    "cached_304": vr_cnt > 0 and vr_cached == vr_cnt,
                    "rate_limited": vr_stats["rate_limited"] > 0,
                    "items_fetched": vr_cnt,
                    "parse_errors": vr_stats["parse_errors"],
                    "avg_items_7d": None,
                    "payload_hash": None,
                    "duration_ms": 0,
                    "error": f"{vr_stats['fetch_errors']} erreurs HTTP / {vr_stats['parse_errors']} parse" if (vr_stats["fetch_errors"] or vr_stats["parse_errors"]) else None,
                    "started_at": clock_iso,
                    "finished_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
                }
            )
            health_rows.append(
                {
                    "source_id": "osv_dev",
                    "status": "degraded" if (osv_stats["parse_errors"] > 0 or osv_stats["fetch_errors"] > 20) else "ok",
                    "http_status": 200 if osv_cnt else None,
                    "cached_304": osv_cnt > 0 and osv_cached == osv_cnt,
                    "rate_limited": osv_stats["rate_limited"] > 0,
                    "items_fetched": osv_cnt,
                    "parse_errors": osv_stats["parse_errors"],
                    "avg_items_7d": None,
                    "payload_hash": None,
                    "duration_ms": 0,
                    "error": f"{osv_stats['fetch_errors']} erreurs HTTP / {osv_stats['parse_errors']} parse" if (osv_stats["fetch_errors"] or osv_stats["parse_errors"]) else None,
                    "started_at": clock_iso,
                    "finished_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
                }
            )

        # Persister la santé des sources AVANT d'évaluer `ref_freshness`
        self.repo.record_source_health(run_id, health_rows)

        # 6. Évaluer toutes les décisions v3 (pure rules)
        kev_map = self.repo.load_kev_catalog_map()
        certfr_map = self.repo.load_certfr_catalog_map()
        watchlist = self.repo.list_watchlist()
        ref_freshness = _compute_reference_freshness(
            self.repo, all_sources, clock, self.settings.reference_stale_hours
        )
        prev_run_id, prev_snaps = self.repo.get_previous_snapshot_map_v3(run_id)
        is_first_run = prev_run_id is None

        signals_v3: list[dict[str, Any]] = []
        for sig_key, obs_list in grouped.items():
            feats = build_signal_features_v3(
                sig_key=sig_key,
                obs_list=obs_list,
                source_meta_map=source_meta_map,
                kev_map=kev_map,
                certfr_map=certfr_map,
                epss_map=epss_map,
                vulnrich_map=vr_map,
                osv_map=osv_map,
                ref_freshness=ref_freshness,
                epss_model_shifted=bool(epss_info.get("model_shifted")),
                watchlist=watchlist,
                run_clock=clock,
            )
            decision = evaluate_signal_v3(
                feats,
                run_id=run_id,
                run_clock=clock,
                rules_version=RULES_VERSION,
                prev_snapshot=prev_snaps.get(sig_key),
                is_first_run=is_first_run,
            )
            signals_v3.append(decision)

        signals_v3.sort(key=lambda s: (s["priority_rank"], s["last_seen_at"]), reverse=True)
        lanes = {"early_signal": 0, "confirmed_exploited": 0, "context": 0}
        for s in signals_v3:
            lanes[s["lane"]] = lanes.get(s["lane"], 0) + 1

        # 7. Couche IA strictement non décisionnaire (double coupe-circuit appels + USD/jour)
        llm_stats: dict[str, Any] = {
            "enabled": False,
            "generated": 0,
            "cached": 0,
            "provider": None,
            "model": None,
            "exec_summary_status": "disabled",
            "diffs_qualified": 0,
            "extractions_generated": 0,
            "extractions_cached": 0,
            "contradictions_checked": 0,
            "contradictions_found": 0,
            "campaigns_count": 0,
            "playbooks_generated": 0,
            "weekly_rssi_status": "disabled",
            "run_cost_usd": 0.0,
            "today_cost_usd": 0.0,
        }
        if not skip_llm:
            from app.services.llm_summarizer import (
                analyze_multisource_contradictions,
                correlate_campaigns,
                effective_llm_interval,
                extract_missing_metadata,
                fetch_openrouter_account_snapshot,
                generate_exec_summary,
                generate_soc_playbooks,
                generate_weekly_rssi_brief,
                qualify_advisory_diffs,
            )
            pace = effective_llm_interval(self.settings)

            # 7a. Qualification IA des diffs silencieux d'avis éditeur
            diff_res = await qualify_advisory_diffs(self.settings, self.repo, signals_v3, run_id=run_id)
            if diff_res.get("attempts", 0) > 0 and pace > 0:
                await asyncio.sleep(pace)

            # 7b. Détection IA des contradictions multi-sources
            contra_res = await analyze_multisource_contradictions(self.settings, self.repo, signals_v3, run_id=run_id)
            if contra_res.get("attempts", 0) > 0 and pace > 0:
                await asyncio.sleep(pace)

            # 7c. Corrélation IA de campagnes thématiques
            camp_res = await correlate_campaigns(self.settings, self.repo, signals_v3, run_id=run_id)
            campaigns_list = camp_res.get("campaigns") or []
            if camp_res.get("status") == "generated" and pace > 0:
                await asyncio.sleep(pace)

            # 7d. Briefing exécutif IA (prioritaire, enrichi des diffs, campagnes et contradictions)
            exec_banners = [
                {"feed": rf, "message": f"Flux de référence {rf.upper()} en retard (> {self.settings.reference_stale_hours} h)"}
                for rf, st in ref_freshness.items()
                if st != "ok"
            ]
            exec_res = await generate_exec_summary(
                self.settings,
                self.repo,
                signals_v3,
                run_id=run_id,
                lanes=lanes,
                observations=obs_stats,
                banners=exec_banners,
                is_first_run=is_first_run,
                qualified_diffs=diff_res.get("non_editorial") or [],
                campaigns=campaigns_list,
                contradictions_found=int(contra_res.get("found") or 0),
            )
            if exec_res["status"] not in ("disabled", "cached_unchanged", "quota_exhausted") and pace > 0:
                await asyncio.sleep(pace)

            # 7e. Résumés opérationnels (+ exposition / mitigation dans le même appel)
            llm_stats = await summarize_top_signals(self.settings, self.repo, signals_v3, run_id=run_id)
            if llm_stats.get("attempts", 0) > 0 and pace > 0:
                await asyncio.sleep(pace)

            # 7f. Extraction structurée de secours (pré-CVE / Non identifié / impact inconnu)
            ext_res = await extract_missing_metadata(self.settings, self.repo, signals_v3, run_id=run_id)
            if ext_res.get("attempts", 0) > 0 and pace > 0:
                await asyncio.sleep(pace)

            # 7g. Fiches d'action SOC / détection sourcées verbatim
            play_res = await generate_soc_playbooks(self.settings, self.repo, signals_v3, run_id=run_id)
            if play_res.get("attempts", 0) > 0 and pace > 0:
                await asyncio.sleep(pace)

            # 7h. Note hebdomadaire RSSI / COMEX (1 appel par semaine ISO)
            from app.services.metrics_service import MetricsService
            wk_trends = MetricsService(self.repo).get_trends()
            weekly_res = await generate_weekly_rssi_brief(
                self.settings,
                self.repo,
                signals_v3,
                trends=wk_trends,
                campaigns=campaigns_list,
                run_id=run_id,
            )

            # 7i. Comptabilité FinOps par run & snapshot solde OpenRouter
            today_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            run_agg = self.repo.get_llm_run_aggregates(run_id)
            run_calls = int(run_agg.get("calls") or 0)
            run_cost = float(run_agg.get("cost_usd") or 0.0)
            total_cache_hits = (
                int(exec_res.get("cached") or 0)
                + int(llm_stats.get("cached") or 0)
                + int(ext_res.get("cached") or 0)
                + int(contra_res.get("cached") or 0)
                + int(camp_res.get("cached") or 0)
                + int(play_res.get("cached") or 0)
                + int(weekly_res.get("cached") or 0)
            )
            avg_call_cost = (run_cost / run_calls) if run_calls > 0 else 0.00025
            estimated_saved = round(total_cache_hits * avg_call_cost, 6)
            self.repo.record_llm_run_finops(
                {
                    "run_id": run_id,
                    "recorded_at": clock_iso,
                    "calls_made": run_calls,
                    "cache_hits": total_cache_hits,
                    "cost_usd": run_cost,
                    "estimated_saved_usd": estimated_saved,
                }
            )
            await fetch_openrouter_account_snapshot(self.settings, self.repo)

            llm_stats["exec_summary_status"] = exec_res["status"]
            llm_stats["diffs_qualified"] = diff_res.get("qualified", 0)
            llm_stats["extractions_generated"] = ext_res.get("generated", 0)
            llm_stats["extractions_cached"] = ext_res.get("cached", 0)
            llm_stats["contradictions_checked"] = contra_res.get("checked", 0)
            llm_stats["contradictions_found"] = contra_res.get("found", 0)
            llm_stats["campaigns_count"] = len(campaigns_list)
            llm_stats["campaigns_status"] = camp_res.get("status", "n/a")
            llm_stats["playbooks_generated"] = play_res.get("generated", 0)
            llm_stats["playbooks_cached"] = play_res.get("cached", 0)
            llm_stats["weekly_rssi_status"] = weekly_res.get("status", "n/a")
            llm_stats["calls_today"] = self.repo.get_llm_daily_calls(today_str)
            llm_stats["run_calls"] = run_calls
            llm_stats["run_cost_usd"] = round(run_cost, 6)
            llm_stats["today_cost_usd"] = round(self.repo.get_llm_daily_cost_usd(today_str), 6)
            llm_stats["max_daily_cost_usd"] = float(self.settings.llm_max_daily_cost_usd)

        # 8. Persister signaux actifs (purge zombies), snapshots v3 et run_manifest
        self.repo.replace_active_signals_v3(signals_v3, run_id, clock_iso)
        self.repo.record_snapshots_v3(
            run_id, signals_v3, RULES_VERSION, clock_iso, retention_days=self.settings.snapshot_retention_days
        )

        duration_ms = int((asyncio.get_running_loop().time() - started) * 1000)
        summary = {
            "run_id": run_id,
            "run_clock": clock_iso,
            "rules_version": RULES_VERSION,
            "rules_hash": rules_hash,
            "duration_ms": duration_ms,
            "sources_total": len(health_rows),
            "sources_ok": sum(1 for r in health_rows if r["status"] == "ok"),
            "sources_degraded": sum(1 for r in health_rows if r["status"] == "degraded"),
            "sources_rate_limited": sum(1 for r in health_rows if r["status"] == "rate_limited"),
            "sources_error": sum(1 for r in health_rows if r["status"] in ("error", "circuit_open")),
            "sources_cached": sum(1 for r in health_rows if r["cached_304"]),
            "kev_catalog_size": len(kev_map),
            "epss_info": epss_info,
            "observations": obs_stats,
            "signals_total": len(signals_v3),
            "lanes": lanes,
            "is_first_run": is_first_run,
            "reference_freshness": ref_freshness,
            "llm": llm_stats,
        }
        sources_manifest = {
            r["source_id"]: {
                "status": r["status"],
                "items": r["items_fetched"],
                "payload_hash": r.get("payload_hash"),
                "parse_errors": r["parse_errors"],
            }
            for r in health_rows
        }
        self.repo.record_run_manifest(run_id, clock_iso, RULES_VERSION, rules_hash, sources_manifest, summary)

        return {**summary, "source_runs": health_rows}

    def replay(self, run_id: str) -> dict[str, Any]:
        """Rejoue déterministement les règles v3 à partir du manifest et des observations figées."""
        manifest = self.repo.get_run_manifest(run_id)
        if not manifest:
            raise ValueError(f"Run manifest introuvable : {run_id}")
        clock = _parse_iso(manifest["run_clock"])
        assert clock is not None

        all_sources = self.repo.list_sources()
        source_meta_map = build_source_meta_map(all_sources)
        active_obs = self.repo.load_latest_observations_window(self.settings.active_window_days, clock)
        grouped = _group_observations_to_signals(active_obs)
        all_cve_ids = sorted(k for k in grouped.keys() if CVE_RE.fullmatch(k))

        history_grouped = self.repo.load_epss_history_grouped(all_cve_ids)
        from app.collectors.epss_bulk import compute_deltas_by_date
        epss_map = {
            c: compute_deltas_by_date(history_grouped.get(c, []), as_of_date=clock.date().isoformat())
            for c in all_cve_ids
        }
        kev_map = self.repo.load_kev_catalog_map()
        certfr_map = self.repo.load_certfr_catalog_map()
        ref_freshness = (manifest.get("summary") or {}).get("reference_freshness") or {
            "kev": "ok", "nvd": "ok", "certfr": "ok", "epss": "ok"
        }

        replayed_lanes = {"early_signal": 0, "confirmed_exploited": 0, "context": 0}
        for sig_key, obs_list in grouped.items():
            feats = build_signal_features_v3(
                sig_key=sig_key,
                obs_list=obs_list,
                source_meta_map=source_meta_map,
                kev_map=kev_map,
                certfr_map=certfr_map,
                epss_map=epss_map,
                vulnrich_map={},
                osv_map={},
                ref_freshness=ref_freshness,
                epss_model_shifted=False,
                watchlist=[],
                run_clock=clock,
            )
            dec = evaluate_signal_v3(feats, run_id=run_id, run_clock=clock, rules_version=RULES_VERSION, is_first_run=True)
            replayed_lanes[dec["lane"]] += 1

        return {
            "run_id": run_id,
            "run_clock": manifest["run_clock"],
            "original_rules_version": manifest["rules_version"],
            "replay_rules_version": RULES_VERSION,
            "original_lanes": (manifest.get("summary") or {}).get("lanes"),
            "replayed_lanes": replayed_lanes,
            "signals_evaluated": len(grouped),
        }
