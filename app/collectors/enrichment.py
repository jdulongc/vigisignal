"""Enrichissement prédictif : FIRST.org EPSS (30j), CVE.org / CISA Vulnrichment (SSVC), OSV.dev (PURL)."""

from __future__ import annotations

import asyncio
import hashlib
import json
from typing import Any

from app.collectors.http_client import ResilientAsyncHttpClient


def parse_epss_response(payload: str) -> dict[str, dict[str, Any]]:
    """Parse la réponse FIRST.org EPSS (avec `scope=time-series`), valide [0,1] et calcule Δ7j et Δ30j."""
    data = json.loads(payload)
    model_version = data.get("model") or data.get("model_version") or None
    out: dict[str, dict[str, Any]] = {}
    for row in data.get("data", []) or []:
        cve = (row.get("cve") or "").upper()
        if not cve:
            continue
        try:
            current_epss = float(row.get("epss", 0.0))
        except Exception:
            continue
        if not (0.0 <= current_epss <= 1.0):
            continue
        try:
            percentile = float(row.get("percentile", 0.0))
        except Exception:
            percentile = 0.0
        current_date = str(row.get("date") or "")

        series: list[dict[str, Any]] = []
        if current_date:
            series.append({"date": current_date, "epss": round(current_epss, 5)})
        for ts in row.get("time-series") or []:
            try:
                val = float(ts.get("epss", 0.0))
                if 0.0 <= val <= 1.0:
                    series.append({"date": str(ts.get("date") or ""), "epss": round(val, 5)})
            except Exception:
                continue
        series = [pt for pt in series if pt["date"]]
        seen_dates: set[str] = set()
        dedup_series: list[dict[str, Any]] = []
        for pt in series:
            if pt["date"] not in seen_dates:
                seen_dates.add(pt["date"])
                dedup_series.append(pt)
        dedup_series.sort(key=lambda pt: pt["date"])

        d7 = 0.0
        d30 = 0.0
        if dedup_series:
            latest_val = dedup_series[-1]["epss"]
            idx_7 = max(0, len(dedup_series) - 8)
            d7 = round(latest_val - dedup_series[idx_7]["epss"], 5)
            d30 = round(latest_val - dedup_series[0]["epss"], 5)
            current_epss = latest_val

        out[cve] = {
            "epss_score": current_epss,
            "epss_percentile": percentile,
            "epss_delta_7d": d7,
            "epss_delta_30d": d30,
            "epss_series": dedup_series[-15:],
            "model_version": str(model_version) if model_version else None,
        }
    return out


def parse_vulnrichment_response(payload: str) -> dict[str, Any]:
    """Extrait la matrice CISA SSVC, datePublished CVE Record, cvss_vector, CPE/vendor/product CNA et CWE."""
    data = json.loads(payload)
    meta = data.get("cveMetadata") or {}
    date_published = meta.get("datePublished") or None
    containers = data.get("containers") or {}
    cna = containers.get("cna") or {}
    adps = containers.get("adp") or []

    cna_vendor = None
    cna_product = None
    cpes: list[str] = []
    cwes: list[str] = []
    cvss: float | None = None
    cvss_vector: str | None = None

    for aff in cna.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        if not cna_vendor and aff.get("vendor") and aff.get("vendor") != "n/a":
            cna_vendor = str(aff["vendor"])
        if not cna_product and aff.get("product") and aff.get("product") != "n/a":
            cna_product = str(aff["product"])
        for cpe in aff.get("cpes") or []:
            if isinstance(cpe, str) and (cpe.startswith("cpe:2.3:") or cpe.startswith("cpe:/")) and cpe not in cpes:
                cpes.append(cpe)

    for pt in cna.get("problemTypes") or []:
        for desc in pt.get("descriptions") or []:
            cid = desc.get("cweId")
            if isinstance(cid, str) and cid.upper().startswith("CWE-") and cid.upper() not in cwes:
                cwes.append(cid.upper())

    for m in cna.get("metrics") or []:
        if isinstance(m, dict):
            for k in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
                mobj = m.get(k) or {}
                bs = mobj.get("baseScore")
                if isinstance(bs, (int, float)):
                    if cvss is None or float(bs) >= cvss:
                        cvss = float(bs)
                        vec = mobj.get("vectorString")
                        if isinstance(vec, str) and vec:
                            cvss_vector = vec

    ssvc: dict[str, str] = {}
    for adp in adps:
        if not isinstance(adp, dict):
            continue
        for m in adp.get("metrics") or []:
            if not isinstance(m, dict):
                continue
            other = m.get("other") or {}
            if str(other.get("type") or "").lower() == "ssvc":
                content = other.get("content") or {}
                for opt in content.get("options") or []:
                    if isinstance(opt, dict):
                        for k, v in opt.items():
                            kl = k.lower().replace(" ", "_").replace("-", "_")
                            ssvc[kl] = str(v).lower()
            for k in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
                mobj = m.get(k) or {}
                bs = mobj.get("baseScore")
                if isinstance(bs, (int, float)) and cvss is None:
                    cvss = float(bs)
                    vec = mobj.get("vectorString")
                    if isinstance(vec, str) and vec:
                        cvss_vector = vec
        for pt in adp.get("problemTypes") or []:
            for desc in pt.get("descriptions") or []:
                cid = desc.get("cweId")
                if isinstance(cid, str) and cid.upper().startswith("CWE-") and cid.upper() not in cwes:
                    cwes.append(cid.upper())

    return {
        "cna_vendor": cna_vendor,
        "cna_product": cna_product,
        "cpes": cpes[:10],
        "cwes": cwes[:10],
        "cvss_score": cvss,
        "cvss_vector": cvss_vector,
        "date_published": date_published,
        "ssvc": ssvc,
    }


def parse_osv_response(payload: str) -> dict[str, Any]:
    """Extrait les PURL, dépôts source et écosystèmes depuis api.osv.dev/v1/vulns/<CVE>."""
    data = json.loads(payload)
    purls: list[str] = []
    aliases: list[str] = []
    for a in data.get("aliases") or []:
        if isinstance(a, str):
            aliases.append(a)
    for aff in data.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        pkg = aff.get("package") or {}
        purl = pkg.get("purl")
        if isinstance(purl, str) and purl.startswith("pkg:") and purl not in purls:
            purls.append(purl)
        elif pkg.get("ecosystem") and pkg.get("name"):
            eco = str(pkg["ecosystem"]).lower().replace(" ", "-")
            name = str(pkg["name"])
            synth = f"pkg:{eco}/{name}"
            if synth not in purls:
                purls.append(synth)
        for rng in aff.get("ranges") or []:
            if isinstance(rng, dict):
                repo = str(rng.get("repo") or "").rstrip("/")
                if "github.com/" in repo:
                    slug = repo.split("github.com/", 1)[1].removesuffix(".git")
                    if "/" in slug:
                        synth = f"pkg:github/{slug}"
                        if synth not in purls:
                            purls.append(synth)
    return {
        "osv_id": data.get("id"),
        "summary": data.get("summary") or "",
        "purls": purls[:12],
        "aliases": aliases[:10],
    }


async def enrich_epss(
    client: ResilientAsyncHttpClient,
    cves: list[str],
    ttl_seconds: int = 21600,
    force_refresh: bool = False,
) -> tuple[dict[str, dict[str, Any]], int, bool]:
    """Fallback API FIRST.org EPSS par lots de 40 si le CSV quotidien complet est indisponible."""
    unique = [c for c in dict.fromkeys(cves) if c.startswith("CVE-")]
    if not unique:
        return {}, 0, False
    results: dict[str, dict[str, Any]] = {}
    batch_size = 40
    batches = [unique[i : i + batch_size] for i in range(0, len(unique), batch_size)]
    any_ok = False
    for batch in batches[:10]:
        joined = ",".join(batch)
        batch_key = hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16]
        url = f"https://api.first.org/data/v1/epss?cve={joined}&scope=time-series"
        res = await client.fetch(
            source_id="first_epss",
            url=url,
            cache_key=f"epss:{batch_key}",
            ttl_seconds=ttl_seconds,
            timeout_seconds=20.0,
            force_refresh=force_refresh,
            respect_circuit_breaker=True,
            allowed_hosts=["api.first.org"],
        )
        if res.ok and res.text:
            any_ok = True
            try:
                results.update(parse_epss_response(res.text))
            except Exception as exc:
                import logging
                logging.getLogger(__name__).warning("EPSS API parse error: %s", exc)
    return results, len(results), any_ok


async def enrich_vulnrichment(
    client: ResilientAsyncHttpClient,
    cves: list[str],
    ttl_seconds: int = 21600,
    force_refresh: bool = False,
) -> tuple[dict[str, dict[str, Any]], int, int, dict[str, int]]:
    """Enrichit les CVE prioritaires via cveawg.mitre.org (SSVC + CNA affected + CPE)."""
    results: dict[str, dict[str, Any]] = {}
    cached_hits = 0
    stats = {"fetch_errors": 0, "parse_errors": 0, "rate_limited": 0}

    async def _one(cve: str) -> None:
        nonlocal cached_hits
        url = f"https://cveawg.mitre.org/api/cve/{cve}"
        res = await client.fetch(
            source_id="cve_vulnrichment",
            url=url,
            cache_key=f"vulnrich:{cve}",
            ttl_seconds=ttl_seconds,
            timeout_seconds=12.0,
            force_refresh=force_refresh,
            respect_circuit_breaker=True,
            allowed_hosts=["cveawg.mitre.org"],
        )
        if res.cached_304 or res.cached_ttl:
            cached_hits += 1
        if res.rate_limited:
            stats["rate_limited"] += 1
        if not res.ok:
            if res.status_code != 404:
                stats["fetch_errors"] += 1
            return
        if res.text:
            try:
                results[cve] = parse_vulnrichment_response(res.text)
            except Exception as exc:
                import logging
                logging.getLogger(__name__).warning("Vulnrichment parse error for %s: %s", cve, exc)
                stats["parse_errors"] += 1

    await asyncio.gather(*[_one(c) for c in cves])
    return results, len(results), cached_hits, stats


async def enrich_osv(
    client: ResilientAsyncHttpClient,
    cves: list[str],
    ttl_seconds: int = 43200,
    force_refresh: bool = False,
) -> tuple[dict[str, dict[str, Any]], int, int, dict[str, int]]:
    """Enrichit les CVE prioritaires via OSV.dev pour récupérer les PURL / écosystèmes."""
    results: dict[str, dict[str, Any]] = {}
    cached_hits = 0
    stats = {"fetch_errors": 0, "parse_errors": 0, "rate_limited": 0}

    async def _one(cve: str) -> None:
        nonlocal cached_hits
        url = f"https://api.osv.dev/v1/vulns/{cve}"
        res = await client.fetch(
            source_id="osv_dev",
            url=url,
            cache_key=f"osv:{cve}",
            ttl_seconds=ttl_seconds,
            timeout_seconds=10.0,
            force_refresh=force_refresh,
            respect_circuit_breaker=True,
            allowed_hosts=["api.osv.dev"],
        )
        if res.cached_304 or res.cached_ttl:
            cached_hits += 1
        if res.rate_limited:
            stats["rate_limited"] += 1
        if not res.ok:
            if res.status_code != 404:
                stats["fetch_errors"] += 1
            return
        if res.text:
            try:
                parsed = parse_osv_response(res.text)
                if parsed.get("purls"):
                    results[cve] = parsed
            except Exception as exc:
                import logging
                logging.getLogger(__name__).warning("OSV parse error for %s: %s", cve, exc)
                stats["parse_errors"] += 1

    await asyncio.gather(*[_one(c) for c in cves])
    return results, len(results), cached_hits, stats
