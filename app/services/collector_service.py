"""Orchestrateur de collecte asynchrone, enrichissement, agrégation et scoring VigiSignal v2."""

from __future__ import annotations

import asyncio
import json
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlencode

from app.collectors.enrichment import enrich_epss, enrich_osv, enrich_vulnrichment
from app.collectors.http_client import ResilientAsyncHttpClient
from app.collectors.parsers import parse_certfr_json_detail, parse_source_payload
from app.collectors.registry import load_sources_yaml
from app.config import Settings
from app.domain.attribution import resolve_attribution
from app.domain.models import RawItem
from app.domain.scoring import compute_signal_score
from app.storage.database import utc_now_iso
from app.storage.repositories import Repository


def _parse_iso_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    s = value.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _is_recent(value: str | None, days: int = 14) -> bool:
    dt = _parse_iso_dt(value)
    if not dt:
        return False
    return (datetime.now(timezone.utc) - dt) <= timedelta(days=days)


class CollectorService:
    """Coordonne la collecte multi-sources, les caches, les snapshots et le scoring v2."""

    def __init__(self, settings: Settings, repo: Repository) -> None:
        self.settings = settings
        self.repo = repo

    def ensure_sources_synced(self) -> None:
        if self.settings.sources_yaml.exists():
            yaml_sources = load_sources_yaml(self.settings.sources_yaml)
            self.repo.sync_sources_from_yaml(yaml_sources)

    def _build_nvd_url(self, src: dict[str, Any]) -> str:
        cfg = src.get("config") or {}
        days_back = int(cfg.get("days_back", 7))
        per_page = int(cfg.get("results_per_page", 200))
        now = datetime.now(timezone.utc)
        start = now - timedelta(days=days_back)
        params = {
            "lastModStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "lastModEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "resultsPerPage": str(per_page),
        }
        return f"{src['url']}?{urlencode(params)}"

    async def _collect_msrc(
        self, client: ResilientAsyncHttpClient, src: dict[str, Any], force_refresh: bool
    ) -> tuple[list[RawItem], dict[str, Any]]:
        """Optimisation anti-bottleneck MSRC CVRF : vérifie CurrentReleaseDate avant de télécharger."""
        started = utc_now_iso()
        t0 = asyncio.get_running_loop().time()
        sid = src["source_id"]
        updates_res = await client.fetch(
            source_id=sid,
            url=src["url"],
            cache_key="msrc:updates_index",
            ttl_seconds=min(int(src["ttl_seconds"]), 3600),
            timeout_seconds=float(src["timeout_seconds"]),
            headers={"Accept": "application/json"},
            force_refresh=force_refresh,
        )
        if not updates_res.ok or not updates_res.text:
            dur = int((asyncio.get_running_loop().time() - t0) * 1000)
            return [], {
                "source_id": sid,
                "status": "circuit_open" if updates_res.skipped_circuit_open else "error",
                "http_status": updates_res.status_code,
                "cached_304": False,
                "items_fetched": 0,
                "duration_ms": dur,
                "error": updates_res.error,
                "started_at": started,
                "finished_at": utc_now_iso(),
            }
        try:
            updates_data = json.loads(updates_res.text)
            values = updates_data.get("value") or []
            values.sort(key=lambda x: str(x.get("CurrentReleaseDate") or ""), reverse=True)
            latest = values[0] if values else None
        except Exception as exc:
            dur = int((asyncio.get_running_loop().time() - t0) * 1000)
            return [], {
                "source_id": sid,
                "status": "parse_error",
                "http_status": updates_res.status_code,
                "cached_304": False,
                "items_fetched": 0,
                "duration_ms": dur,
                "error": str(exc)[:200],
                "started_at": started,
                "finished_at": utc_now_iso(),
            }

        if not latest or not latest.get("CvrfUrl"):
            dur = int((asyncio.get_running_loop().time() - t0) * 1000)
            return [], {
                "source_id": sid,
                "status": "ok",
                "http_status": 200,
                "cached_304": updates_res.cached_304 or updates_res.cached_ttl,
                "items_fetched": 0,
                "duration_ms": dur,
                "error": None,
                "started_at": started,
                "finished_at": utc_now_iso(),
            }

        doc_id = str(latest.get("ID") or "latest")
        release_date = str(latest.get("CurrentReleaseDate") or "")
        doc_cache_key = f"msrc_doc:{doc_id}"
        cached_doc = self.repo.get_http_cache(doc_cache_key)
        cached_items_hit = False

        if (
            not force_refresh
            and cached_doc
            and (cached_doc.get("meta") or {}).get("current_release_date") == release_date
            and cached_doc.get("payload_text")
        ):
            payload_text = cached_doc["payload_text"]
            cached_items_hit = True
            http_status = 304
        else:
            cvrf_res = await client.fetch(
                source_id=sid,
                url=str(latest["CvrfUrl"]),
                cache_key=doc_cache_key,
                ttl_seconds=int(src["ttl_seconds"]),
                timeout_seconds=max(25.0, float(src["timeout_seconds"])),
                headers={"Accept": "application/json"},
                force_refresh=force_refresh,
            )
            if not cvrf_res.ok or not cvrf_res.text:
                dur = int((asyncio.get_running_loop().time() - t0) * 1000)
                return [], {
                    "source_id": sid,
                    "status": "error",
                    "http_status": cvrf_res.status_code,
                    "cached_304": False,
                    "items_fetched": 0,
                    "duration_ms": dur,
                    "error": cvrf_res.error,
                    "started_at": started,
                    "finished_at": utc_now_iso(),
                }
            payload_text = cvrf_res.text
            cached_items_hit = cvrf_res.cached_304 or cvrf_res.cached_ttl
            http_status = cvrf_res.status_code
            self.repo.set_http_cache(
                cache_key=doc_cache_key,
                url=str(latest["CvrfUrl"]),
                payload_text=payload_text,
                ttl_seconds=int(src["ttl_seconds"]),
                etag=cvrf_res.etag,
                last_modified=cvrf_res.last_modified,
                meta={"current_release_date": release_date, "doc_id": doc_id},
            )

        items = parse_source_payload(src, payload_text)
        dur = int((asyncio.get_running_loop().time() - t0) * 1000)
        return items, {
            "source_id": sid,
            "status": "cached" if cached_items_hit else "ok",
            "http_status": http_status,
            "cached_304": cached_items_hit,
            "items_fetched": len(items),
            "duration_ms": dur,
            "error": None,
            "started_at": started,
            "finished_at": utc_now_iso(),
        }

    async def _collect_certfr_enrich(
        self, client: ResilientAsyncHttpClient, src: dict[str, Any], items: list[RawItem], force_refresh: bool
    ) -> list[RawItem]:
        """Enrichit les avis/alertes CERT-FR les plus récents via leur endpoint `/json/` ANSSI."""
        top_items = items[: self.settings.certfr_enrich_top]

        async def _enrich_one(item: RawItem) -> None:
            if not item.url or "cert.ssi.gouv.fr" not in item.url:
                return
            json_url = item.url.rstrip("/") + "/json/"
            res = await client.fetch(
                source_id=src["source_id"],
                url=json_url,
                cache_key=f"certfr_json:{json_url}",
                ttl_seconds=max(3600, int(src["ttl_seconds"])),
                timeout_seconds=12.0,
                force_refresh=force_refresh,
                respect_circuit_breaker=False,
            )
            if res.ok and res.text:
                detail = parse_certfr_json_detail(res.text)
                if detail.get("cves"):
                    item.cve_ids = list(dict.fromkeys(item.cve_ids + detail["cves"]))
                if detail.get("summary") and len(detail["summary"]) > len(item.summary):
                    item.summary = detail["summary"][:1500]
                if detail.get("published_at") and not item.published_at:
                    item.published_at = detail["published_at"]

        await asyncio.gather(*[_enrich_one(it) for it in top_items])
        return items

    async def _collect_single_source(
        self, client: ResilientAsyncHttpClient, src: dict[str, Any], force_refresh: bool
    ) -> tuple[list[RawItem], dict[str, Any]]:
        sid = src["source_id"]
        if sid == "msrc_cvrf":
            return await self._collect_msrc(client, src, force_refresh)

        started = utc_now_iso()
        t0 = asyncio.get_running_loop().time()
        cfg = src.get("config") or {}
        headers: dict[str, str] = {}
        if sid == "nvd_api":
            url = self._build_nvd_url(src)
            if self.settings.nvd_api_key:
                headers["apiKey"] = self.settings.nvd_api_key
        else:
            url = src["url"]

        if sid == "enisa_euvd":
            all_urls = [url] + list(cfg.get("extra_urls") or [])
            combined: list[RawItem] = []
            last_code: int | None = None
            any_ok = False
            all_cached = True
            last_err: str | None = None
            for idx, u in enumerate(all_urls):
                res = await client.fetch(
                    source_id=sid,
                    url=u,
                    ttl_seconds=int(src["ttl_seconds"]),
                    timeout_seconds=float(src["timeout_seconds"]),
                    force_refresh=force_refresh,
                )
                last_code = res.status_code
                if res.ok and res.text:
                    any_ok = True
                    if not (res.cached_304 or res.cached_ttl):
                        all_cached = False
                    sub_cfg = dict(cfg)
                    if "exploited" in u:
                        sub_cfg["exploited_feed"] = True
                    try:
                        sub_src = dict(src, config=sub_cfg)
                        combined.extend(parse_source_payload(sub_src, res.text))
                    except Exception as exc:
                        last_err = str(exc)[:180]
                else:
                    last_err = res.error
            # Déduplication par external_id en fusionnant les tags
            dedup: dict[str, RawItem] = {}
            for it in combined:
                if it.external_id in dedup:
                    dedup[it.external_id].tags = list(dict.fromkeys(dedup[it.external_id].tags + it.tags))
                    dedup[it.external_id].cve_ids = list(dict.fromkeys(dedup[it.external_id].cve_ids + it.cve_ids))
                else:
                    dedup[it.external_id] = it
            final_items = list(dedup.values())
            dur = int((asyncio.get_running_loop().time() - t0) * 1000)
            return final_items, {
                "source_id": sid,
                "status": ("cached" if all_cached else "ok") if any_ok else "error",
                "http_status": last_code,
                "cached_304": any_ok and all_cached,
                "items_fetched": len(final_items),
                "duration_ms": dur,
                "error": None if any_ok else last_err,
                "started_at": started,
                "finished_at": utc_now_iso(),
            }

        res = await client.fetch(
            source_id=sid,
            url=url,
            ttl_seconds=int(src["ttl_seconds"]),
            timeout_seconds=float(src["timeout_seconds"]),
            headers=headers,
            force_refresh=force_refresh,
        )
        if not res.ok or not res.text:
            dur = int((asyncio.get_running_loop().time() - t0) * 1000)
            return [], {
                "source_id": sid,
                "status": "circuit_open" if res.skipped_circuit_open else "error",
                "http_status": res.status_code,
                "cached_304": False,
                "items_fetched": 0,
                "duration_ms": dur,
                "error": res.error,
                "started_at": started,
                "finished_at": utc_now_iso(),
            }

        try:
            items = parse_source_payload(src, res.text)
            if cfg.get("enrich_json") and src["parser"] == "certfr_rss":
                items = await self._collect_certfr_enrich(client, src, items, force_refresh)
            dur = int((asyncio.get_running_loop().time() - t0) * 1000)
            is_cached = res.cached_304 or res.cached_ttl
            return items, {
                "source_id": sid,
                "status": "cached" if is_cached else "ok",
                "http_status": res.status_code,
                "cached_304": is_cached,
                "items_fetched": len(items),
                "duration_ms": dur,
                "error": None,
                "started_at": started,
                "finished_at": utc_now_iso(),
            }
        except Exception as exc:
            dur = int((asyncio.get_running_loop().time() - t0) * 1000)
            return [], {
                "source_id": sid,
                "status": "parse_error",
                "http_status": res.status_code,
                "cached_304": False,
                "items_fetched": 0,
                "duration_ms": dur,
                "error": f"{type(exc).__name__}: {str(exc)[:180]}",
                "started_at": started,
                "finished_at": utc_now_iso(),
            }

    async def run_collection(self, force_refresh: bool = False) -> dict[str, Any]:
        """Exécute un cycle complet de collecte, enrichissement, scoring, clustering et snapshots."""
        self.ensure_sources_synced()
        run_id = f"run-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:6]}"
        t_start = asyncio.get_running_loop().time()
        all_sources = self.repo.list_sources(enabled_only=True)
        feed_sources = [s for s in all_sources if s["category"] != "enrichment"]
        enrich_sources = {s["source_id"]: s for s in all_sources if s["category"] == "enrichment"}
        cat_by_source = {s["source_id"]: s["category"] for s in all_sources}

        collected_items: list[RawItem] = []
        run_reports: list[dict[str, Any]] = []

        async with ResilientAsyncHttpClient(self.settings, self.repo) as client:
            results = await asyncio.gather(
                *[self._collect_single_source(client, s, force_refresh) for s in feed_sources]
            )
            for items, report in results:
                collected_items.extend(items)
                run_reports.append(report)
                report["run_id"] = run_id
                self.repo.record_source_run(report)

            # Persistance des items bruts
            self.repo.upsert_raw_items([it.to_dict() for it in collected_items])

            # Chargement de l'ensemble actif (45 jours) pour agrégation cohérente
            active_items = self.repo.load_all_raw_items(max_age_days=45)

            # Regroupement par signal_key (CVE-... ou PRECVE:source:external_id)
            groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
            for it in active_items:
                cves = it.get("cve_ids") or []
                if cves:
                    # On garde les 5 premières CVE d'un avis pour éviter l'explosion combinatoire
                    for cve in cves[:5]:
                        groups[cve.upper()].append(it)
                else:
                    # Signaux pré-CVE uniquement pour CERT-FR, ZDI, PSIRTs critiques ou oss-security
                    sid = it.get("source_id", "")
                    if sid in (
                        "zdi_upcoming",
                        "zdi_published",
                        "certfr_alertes",
                        "certfr_avis",
                        "fortinet_psirt",
                        "paloalto_psirt",
                        "cisco_psirt",
                        "oss_security",
                    ):
                        groups[f"PRECVE:{sid}:{it['external_id'][:80]}"].append(it)

            # Priorisation équilibrée des CVE pour l'enrichissement prédictif :
            # réserve des créneaux aux CVE fraîchement apparues (<= 72 h) ou jamais enrichies
            # afin d'éviter la famine par les anciennes CVE multi-sources.
            now_prio = datetime.now(timezone.utc)
            cut_24h = now_prio - timedelta(hours=24)
            cut_72h = now_prio - timedelta(hours=72)
            cve_candidates: list[tuple[float, bool, bool, str]] = []
            for key, items in groups.items():
                if not key.startswith("CVE-"):
                    continue
                srcs = {i["source_id"] for i in items}
                max_cvss = max((i.get("cvss_score") or 0.0) for i in items)
                prio = len(srcs) * 10.0 + max_cvss
                if "cisa_kev" in srcs or "certfr_alertes" in srcs or "nuclei_templates" in srcs:
                    prio += 15.0
                if "circl_sightings" in srcs or "exploit_db" in srcs:
                    prio += 12.0
                if any(s in srcs for s in ("fortinet_psirt", "paloalto_psirt", "cisco_psirt")):
                    prio += 6.0

                seen_dts = [_parse_iso_dt(i.get("first_seen_at") or i.get("published_at")) for i in items]
                seen_dts = [dt for dt in seen_dts if dt is not None]
                newest_dt = max(seen_dts) if seen_dts else None
                is_24h = bool(newest_dt and newest_dt >= cut_24h)
                is_72h = bool(newest_dt and newest_dt >= cut_72h)
                if is_24h:
                    prio += 12.0
                elif is_72h:
                    prio += 6.0

                uncached = self.repo.get_http_cache(f"vulnrich:{key}") is None
                cve_candidates.append((prio, is_72h, uncached, key))

            cve_candidates.sort(key=lambda t: t[0], reverse=True)

            # EPSS (320 slots) : jusqu'à 140 créneaux réservés aux CVE fraîches (<= 72 h)
            epss_fresh = [c for _, is_72h, _, c in cve_candidates if is_72h][:140]
            epss_seen = set(epss_fresh)
            epss_rest = [c for _, _, _, c in cve_candidates if c not in epss_seen][: max(0, 320 - len(epss_fresh))]
            top_cves_epss = epss_fresh + epss_rest

            # Vulnrichment & OSV.dev (enrich_max_cves) : 50 % réservé aux CVE fraîches/non en cache
            deep_max = self.settings.enrich_max_cves
            fresh_quota = deep_max // 2
            deep_fresh = [c for _, is_72h, uncached, c in cve_candidates if is_72h or uncached][:fresh_quota]
            deep_seen = set(deep_fresh)
            deep_rest = [c for _, _, _, c in cve_candidates if c not in deep_seen][: max(0, deep_max - len(deep_fresh))]
            top_cves_deep = deep_fresh + deep_rest

            # Enrichissements parallèles
            epss_map: dict[str, dict[str, Any]] = {}
            vulnrich_map: dict[str, dict[str, Any]] = {}
            osv_map: dict[str, dict[str, Any]] = {}

            enrich_tasks = []
            if "first_epss" in enrich_sources:
                t_epss = utc_now_iso()
                s_epss = asyncio.get_running_loop().time()
                epss_map, epss_n, epss_ok = await enrich_epss(
                    client,
                    top_cves_epss,
                    ttl_seconds=int(enrich_sources["first_epss"]["ttl_seconds"]),
                    force_refresh=force_refresh,
                )
                rep = {
                    "run_id": run_id,
                    "source_id": "first_epss",
                    "status": "ok" if epss_ok else "error",
                    "http_status": 200 if epss_ok else None,
                    "cached_304": False,
                    "items_fetched": epss_n,
                    "duration_ms": int((asyncio.get_running_loop().time() - s_epss) * 1000),
                    "error": None if epss_ok else "Échec enrichissement EPSS",
                    "started_at": t_epss,
                    "finished_at": utc_now_iso(),
                }
                self.repo.record_source_run(rep)
                run_reports.append(rep)

            if "cve_vulnrichment" in enrich_sources and top_cves_deep:
                t_vr = utc_now_iso()
                s_vr = asyncio.get_running_loop().time()
                vulnrich_map, vr_n, vr_cached = await enrich_vulnrichment(
                    client,
                    top_cves_deep,
                    ttl_seconds=int(enrich_sources["cve_vulnrichment"]["ttl_seconds"]),
                    force_refresh=force_refresh,
                )
                rep = {
                    "run_id": run_id,
                    "source_id": "cve_vulnrichment",
                    "status": "cached" if (vr_n > 0 and vr_cached == vr_n) else ("ok" if vr_n > 0 else "error"),
                    "http_status": 200 if vr_n > 0 else None,
                    "cached_304": vr_n > 0 and vr_cached == vr_n,
                    "items_fetched": vr_n,
                    "duration_ms": int((asyncio.get_running_loop().time() - s_vr) * 1000),
                    "error": None if vr_n > 0 else "Aucun enrichissement SSVC",
                    "started_at": t_vr,
                    "finished_at": utc_now_iso(),
                }
                self.repo.record_source_run(rep)
                run_reports.append(rep)

            if "osv_dev" in enrich_sources and top_cves_deep:
                t_osv = utc_now_iso()
                s_osv = asyncio.get_running_loop().time()
                osv_map, osv_n, osv_cached = await enrich_osv(
                    client,
                    top_cves_deep,
                    ttl_seconds=int(enrich_sources["osv_dev"]["ttl_seconds"]),
                    force_refresh=force_refresh,
                )
                rep = {
                    "run_id": run_id,
                    "source_id": "osv_dev",
                    "status": "cached" if (osv_n > 0 and osv_cached == osv_n) else "ok",
                    "http_status": 200 if osv_n >= 0 else None,
                    "cached_304": osv_n > 0 and osv_cached == osv_n,
                    "items_fetched": osv_n,
                    "duration_ms": int((asyncio.get_running_loop().time() - s_osv) * 1000),
                    "error": None,
                    "started_at": t_osv,
                    "finished_at": utc_now_iso(),
                }
                self.repo.record_source_run(rep)
                run_reports.append(rep)

        # Construction des signaux + enregistrement des observations timeline
        watchlist = self.repo.list_watchlist()
        watch_patterns = [w["pattern"].lower() for w in watchlist]
        sightings_entries: list[dict[str, Any]] = []
        now_dt = datetime.now(timezone.utc)
        now_iso = utc_now_iso()

        # S6 : vérification de la fraîcheur des flux de référence (tri-état bool | None)
        latest_runs = self.repo.get_latest_source_runs()
        def _is_feed_fresh(source_ids: list[str], max_hours: int = 24) -> bool:
            for sid in source_ids:
                lr = latest_runs.get(sid)
                if lr and lr.get("status") in ("ok", "cached"):
                    fin = _parse_iso_dt(lr.get("finished_at"))
                    if fin and (now_dt - fin) <= timedelta(hours=max_hours):
                        return True
            return False

        kev_fresh = _is_feed_fresh(["cisa_kev"])
        certfr_fresh = _is_feed_fresh(["certfr_alertes", "certfr_avis", "certfr_cti"])
        nvd_fresh = _is_feed_fresh(["nvd_api"])

        # S7 : détection d'un changement de version du modèle EPSS
        epss_versions = {v.get("model_version") for v in epss_map.values() if v.get("model_version")}
        cur_epss_model = sorted(epss_versions)[-1] if epss_versions else None
        prev_epss_model = self.repo.get_meta("epss_model_version")
        epss_model_changed = bool(cur_epss_model and prev_epss_model and cur_epss_model != prev_epss_model)
        if cur_epss_model:
            self.repo.set_meta("epss_model_version", cur_epss_model)

        # S11 : chargement des niveaux précédents pour l'hystérésis
        prev_run_ids = self.repo.get_latest_two_run_ids()
        prev_snapshot_map = self.repo.get_snapshots_for_run(prev_run_ids[0]) if prev_run_ids else {}

        # Passe 1 : agrégation des métadonnées et attribution racine vs aval
        draft_signals: list[dict[str, Any]] = []
        for signal_key, items in groups.items():
            cve_id = signal_key if signal_key.startswith("CVE-") else None
            # Titre/résumé le plus informatif
            items_sorted = sorted(
                items,
                key=lambda x: (
                    1 if x["source_id"] in ("cisa_kev", "certfr_alertes", "certfr_avis", "nvd_api") else 0,
                    len(x.get("summary") or ""),
                    str(x.get("source_id") or ""),
                ),
                reverse=True,
            )
            best = items_sorted[0]
            title = best.get("title") or signal_key
            summary = best.get("summary") or ""
            sources = sorted({i["source_id"] for i in items})
            all_tags: set[str] = set()
            all_cwes: list[str] = []
            all_cpes: list[str] = []
            all_purls: list[str] = []
            cvss_score: float | None = None
            cvss_vector: str | None = None
            nvd_status: str | None = None
            official_pub_dates: list[str] = []
            pub_dates: list[str] = []
            seen_first: list[str] = []
            seen_last: list[str] = []
            recent_weapon = False
            recent_kev = False

            for it in items:
                all_tags.update(it.get("tags") or [])
                for cwe in it.get("cwes") or []:
                    if isinstance(cwe, str):
                        cu = cwe.upper()
                        if cu not in all_cwes:
                            all_cwes.append(cu)
                for cpe in it.get("cpes") or []:
                    if cpe not in all_cpes:
                        all_cpes.append(cpe)
                for purl in it.get("purls") or []:
                    if purl not in all_purls:
                        all_purls.append(purl)
                if it.get("cvss_score") is not None:
                    cvss_score = max(cvss_score or 0.0, float(it["cvss_score"]))
                raw_obj = it.get("raw") or {}
                if it["source_id"] == "nvd_api":
                    if raw_obj.get("nvd_status"):
                        nvd_status = str(raw_obj["nvd_status"])
                    if raw_obj.get("cvss_vector") and not cvss_vector:
                        cvss_vector = str(raw_obj["cvss_vector"])
                    if it.get("published_at"):
                        official_pub_dates.append(it["published_at"])
                if it["source_id"] == "circl_last" and it.get("published_at"):
                    official_pub_dates.append(it["published_at"])
                if it.get("published_at"):
                    pub_dates.append(it["published_at"])
                if it.get("first_seen_at"):
                    seen_first.append(it["first_seen_at"])
                if it.get("last_seen_at"):
                    seen_last.append(it["last_seen_at"])

                if it["source_id"] in ("nuclei_templates", "exploit_db", "circl_sightings"):
                    if _is_recent(it.get("published_at") or it.get("first_seen_at"), days=14):
                        if any(t in (it.get("tags") or []) for t in ("nuclei", "exploit_db", "circl_sighting_exploit", "circl_sighting_poc")):
                            recent_weapon = True
                if it["source_id"] == "cisa_kev" and _is_recent(it.get("published_at"), days=14):
                    recent_kev = True

                sightings_entries.append(
                    {
                        "signal_key": signal_key,
                        "source_id": it["source_id"],
                        "source_category": cat_by_source.get(it["source_id"], "early"),
                        "published_at": it.get("published_at"),
                        "first_seen_at": it.get("first_seen_at") or now_iso,
                    }
                )

            vr = vulnrich_map.get(cve_id or "") or {}
            osv = osv_map.get(cve_id or "") or {}
            epss = epss_map.get(cve_id or "") or {}

            for cpe in vr.get("cpes") or []:
                if cpe not in all_cpes:
                    all_cpes.append(cpe)
            for cwe in vr.get("cwes") or []:
                if cwe not in all_cwes:
                    all_cwes.append(cwe)
            if vr.get("cvss_score") is not None:
                cvss_score = max(cvss_score or 0.0, float(vr["cvss_score"]))
            if vr.get("cvss_vector") and not cvss_vector:
                cvss_vector = str(vr["cvss_vector"])
            if vr.get("date_published"):
                official_pub_dates.append(str(vr["date_published"]))
            for purl in osv.get("purls") or []:
                if purl not in all_purls:
                    all_purls.append(purl)

            attr = resolve_attribution(
                title=title,
                summary=summary,
                items=items,
                cpes=all_cpes,
                purls=all_purls,
                cna_vendor=vr.get("cna_vendor"),
                cna_product=vr.get("cna_product"),
            )

            # S6 : tri-état (True si présent, False si flux frais et absent, None si flux obsolète/en panne)
            in_kev_raw = "cisa_kev" in sources
            in_kev_tri: bool | None = True if in_kev_raw else (False if kev_fresh else None)
            in_certfr_raw = any(s.startswith("certfr_") for s in sources)
            in_certfr_tri: bool | None = True if in_certfr_raw else (False if certfr_fresh else None)

            has_nuclei = "nuclei_templates" in sources or "nuclei" in all_tags
            has_exploit_db = "exploit_db" in sources or "exploit_db" in all_tags
            has_poc = has_exploit_db or "poc" in all_tags or "circl_sighting_poc" in all_tags
            circl_exp = "circl_sighting_exploit" in all_tags
            circl_poc = "circl_sighting_poc" in all_tags
            has_active_exp = in_kev_raw or "active_exploitation" in all_tags or circl_exp

            haystack = f"{signal_key} {title} {summary} {attr.root_vendor} {attr.root_product} {' '.join(attr.downstream_vendors)}".lower()
            wl_match = any(pat in haystack for pat in watch_patterns) if watch_patterns else False

            # S1 : priorité aux dates officielles CVE Record / NVD / CIRCL avant les avis distro
            first_pub = min(official_pub_dates) if official_pub_dates else (min(pub_dates) if pub_dates else None)
            first_seen = min(seen_first) if seen_first else now_iso
            last_seen = max(seen_last) if seen_last else now_iso

            draft_signals.append(
                {
                    "signal_key": signal_key,
                    "cve_id": cve_id,
                    "title": title,
                    "summary": summary,
                    "sources": sources,
                    "source_count": len(sources),
                    "in_kev": in_kev_raw,
                    "in_kev_tri": in_kev_tri,
                    "in_certfr": in_certfr_raw,
                    "in_certfr_tri": in_certfr_tri,
                    "nvd_status": nvd_status,
                    "nvd_fresh": nvd_fresh,
                    "cvss_score": round(cvss_score, 1) if cvss_score is not None else None,
                    "cvss_vector": cvss_vector,
                    "epss_score": epss.get("epss_score"),
                    "epss_percentile": epss.get("epss_percentile"),
                    "epss_delta_7d": epss.get("epss_delta_7d"),
                    "epss_delta_30d": epss.get("epss_delta_30d"),
                    "epss_series": epss.get("epss_series") or [],
                    "ssvc": vr.get("ssvc") or {},
                    "cwes": all_cwes[:10],
                    "root_vendor": attr.root_vendor,
                    "root_product": attr.root_product,
                    "canonical_key": attr.canonical_key,
                    "root_cpe": attr.root_cpe,
                    "root_purl": attr.root_purl,
                    "attribution_source": attr.attribution_source,
                    "downstream_vendors": attr.downstream_vendors,
                    "downstream_entries": attr.downstream_entries,
                    "has_poc": has_poc,
                    "has_nuclei": has_nuclei,
                    "has_exploit_db": has_exploit_db,
                    "has_active_exploitation": has_active_exp,
                    "circl_sighting_exploit": circl_exp,
                    "circl_sighting_poc": circl_poc,
                    "recent_weapon_activity": recent_weapon,
                    "recent_kev_addition": recent_kev,
                    "watchlist_match": wl_match,
                    "first_published_at": first_pub,
                    "first_seen_at": first_seen,
                    "last_seen_at": last_seen,
                }
            )

        # Passe 2 : clusters 7j/30j et baseline hebdomadaire médiane/MAD sur 45j (S3)
        cut_7 = now_dt - timedelta(days=7)
        cut_30 = now_dt - timedelta(days=30)
        root_counts_7: dict[str, int] = defaultdict(int)
        root_counts_30: dict[str, int] = defaultdict(int)
        root_weekly_bins: dict[str, list[int]] = defaultdict(lambda: [0] * 6)
        for d in draft_signals:
            ref_dt = _parse_iso_dt(d["first_published_at"]) or _parse_iso_dt(d["last_seen_at"]) or now_dt
            rname = d.get("canonical_key") or d["root_product"] or d["root_vendor"]
            if not rname or str(rname).lower() in ("inconnu", "non identifié", "inconnu/non_identifie"):
                continue
            age_h = (now_dt - ref_dt).days
            if 0 <= age_h < 42:
                root_weekly_bins[rname][age_h // 7] += 1
            if ref_dt >= cut_30:
                root_counts_30[rname] += 1
            if ref_dt >= cut_7:
                root_counts_7[rname] += 1

        # Baseline médiane / MAD sur les semaines antérieures (bins 1..5)
        import statistics as _stats
        root_baseline_med: dict[str, float] = {}
        root_baseline_mad: dict[str, float] = {}
        for rname, bins in root_weekly_bins.items():
            hist = bins[1:]  # semaines J-42..J-7
            if sum(hist) > 0:
                med = float(_stats.median(hist))
                mad = float(_stats.median([abs(x - med) for x in hist]))
                root_baseline_med[rname] = med
                root_baseline_mad[rname] = max(1.0, mad)

        # Passe 3 : scoring final VigiSignal v2 (durci S1-S11)
        final_signals: list[dict[str, Any]] = []
        for d in draft_signals:
            rname = d.get("canonical_key") or d["root_product"] or d["root_vendor"]
            c7 = root_counts_7.get(rname, 0)
            c30 = max(c7, root_counts_30.get(rname, 0))
            vel = round(c7 / c30, 2) if c30 > 0 else 0.0
            prev_lvl = (prev_snapshot_map.get(d["signal_key"]) or {}).get("level")
            scored = compute_signal_score(
                cve_id=d["cve_id"],
                title=d["title"],
                summary=d["summary"],
                sources=d["sources"],
                downstream_vendors=d["downstream_vendors"],
                in_kev=d["in_kev_tri"],
                in_certfr=d["in_certfr_tri"],
                nvd_status=d["nvd_status"],
                nvd_fresh=d["nvd_fresh"],
                cvss_score=d["cvss_score"],
                cvss_vector=d["cvss_vector"],
                epss_score=d["epss_score"],
                epss_delta_7d=d["epss_delta_7d"],
                epss_delta_30d=d["epss_delta_30d"],
                epss_model_changed=epss_model_changed,
                ssvc=d["ssvc"],
                cwes=d["cwes"],
                has_poc=d["has_poc"],
                has_nuclei=d["has_nuclei"],
                has_exploit_db=d["has_exploit_db"],
                has_active_exploitation=d["has_active_exploitation"],
                circl_sighting_exploit=d["circl_sighting_exploit"],
                circl_sighting_poc=d["circl_sighting_poc"],
                recent_weapon_activity=d["recent_weapon_activity"],
                recent_kev_addition=d["recent_kev_addition"],
                root_component_name=d["root_product"] or d["root_vendor"],
                cluster_count_7d=c7,
                cluster_count_30d=c30,
                cluster_velocity_ratio=vel,
                cluster_baseline_median_7d=root_baseline_med.get(rname),
                cluster_baseline_mad_7d=root_baseline_mad.get(rname),
                watchlist_match=d["watchlist_match"],
                first_published_at=d["first_published_at"],
                previous_level=prev_lvl,
                now=now_dt,
            )
            d.update(scored)
            final_signals.append(d)

        # Persistance des signaux, timeline, snapshots & clusters
        self.repo.upsert_signals(final_signals)
        self.repo.record_sightings(sightings_entries)
        self.repo.record_snapshots(run_id, final_signals, retention_days=self.settings.snapshot_retention_days)
        clusters = self._build_clusters(final_signals, now_dt)
        self.repo.replace_clusters(clusters)

        total_ms = int((asyncio.get_running_loop().time() - t_start) * 1000)
        self.repo.set_meta("last_run_id", run_id)
        self.repo.set_meta("last_run_at", now_iso)
        self.repo.set_meta("last_run_duration_ms", str(total_ms))

        ok_count = sum(1 for r in run_reports if r["status"] in ("ok", "cached"))
        cached_count = sum(1 for r in run_reports if r["cached_304"])
        levels = {"Imminent": 0, "Émergent": 0, "Surveillance": 0, "Faible": 0}
        for s in final_signals:
            levels[s["level"]] = levels.get(s["level"], 0) + 1

        return {
            "run_id": run_id,
            "duration_ms": total_ms,
            "sources_total": len(run_reports),
            "sources_ok": ok_count,
            "sources_cached": cached_count,
            "sources_error": len(run_reports) - ok_count,
            "raw_items_collected": len(collected_items),
            "signals_total": len(final_signals),
            "levels": levels,
            "source_runs": run_reports,
        }

    def _build_clusters(self, signals: list[dict[str, Any]], now_dt: datetime) -> list[dict[str, Any]]:
        cut_7 = now_dt - timedelta(days=7)
        cut_30 = now_dt - timedelta(days=30)

        def _agg(cluster_type: str, key_fn: Any) -> list[dict[str, Any]]:
            buckets: dict[str, list[tuple[dict[str, Any], bool]]] = defaultdict(list)
            for s in signals:
                ref_dt = _parse_iso_dt(s.get("first_published_at")) or _parse_iso_dt(s.get("last_seen_at")) or now_dt
                if ref_dt < cut_30:
                    continue
                is_7 = ref_dt >= cut_7
                for name in key_fn(s):
                    if not name or name in ("Inconnu", "Non identifié"):
                        continue
                    buckets[name].append((s, is_7))
            out: list[dict[str, Any]] = []
            for name, entries in buckets.items():
                c30 = len(entries)
                c7 = sum(1 for _, is_7 in entries if is_7)
                if c30 < 2:
                    continue
                sigs = [s for s, _ in entries]
                sigs.sort(key=lambda x: x["score"], reverse=True)
                avg_s = sum(s["score"] for s in sigs) / len(sigs)
                max_s = sigs[0]["score"]
                imm = sum(1 for s in sigs if s["level"] == "Imminent")
                vel = c7 / c30 if c30 > 0 else 0.0
                out.append(
                    {
                        "cluster_key": f"{cluster_type}:{name.lower()}",
                        "cluster_type": cluster_type,
                        "name": name,
                        "signal_count_7d": c7,
                        "signal_count_30d": c30,
                        "avg_score": round(avg_s, 1),
                        "max_score": max_s,
                        "imminent_count": imm,
                        "velocity_ratio": round(vel, 2),
                        "top_signals": [
                            {"signal_key": s["signal_key"], "score": s["score"], "level": s["level"]}
                            for s in sigs[:4]
                        ],
                    }
                )
            out.sort(key=lambda x: (x["imminent_count"], x["signal_count_7d"], x["max_score"]), reverse=True)
            return out[:40]

        root_clusters = _agg(
            "root_component",
            lambda s: [s.get("root_product") or s.get("root_vendor") or ""],
        )
        downstream_clusters = _agg(
            "downstream_vendor",
            lambda s: list(s.get("downstream_vendors") or []),
        )
        return root_clusters + downstream_clusters
