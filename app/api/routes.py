"""Routes FastAPI v1 (rétrocompatibles) et v2 (FTS5, deltas, lead-times, sources dynamiques, RSS)."""

from __future__ import annotations

import csv
import io
import json
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, Response
from pydantic import BaseModel, Field

from app.alerting.rss import build_rss_feed
from app.reporting.markdown_brief import render_brief_markdown
from app.reporting.static_exporter import render_dashboard_html
from app.services.analytics_service import AnalyticsService
from app.services.brief_service import BriefService
from app.services.collector_service import CollectorService
from app.storage.repositories import Repository

router = APIRouter()


class WatchlistCreate(BaseModel):
    kind: str = Field(default="product", pattern="^(vendor|product|cve|keyword)$")
    pattern: str = Field(min_length=2, max_length=120)
    label: str = Field(default="", max_length=120)


class SourceCreate(BaseModel):
    source_id: str = Field(min_length=2, max_length=64, pattern="^[a-z0-9_]+$")
    name: str = Field(min_length=2, max_length=120)
    category: str = Field(default="early", pattern="^(state|vendor|early|enrichment)$")
    parser: str = Field(default="rss_generic")
    url: str = Field(min_length=8, max_length=500)
    enabled: bool = True
    ttl_seconds: int = Field(default=900, ge=60, le=86400)
    timeout_seconds: int = Field(default=15, ge=5, le=60)
    weight: float = Field(default=1.0, ge=0.2, le=2.5)
    config: dict[str, Any] = Field(default_factory=dict)


class SourcePatch(BaseModel):
    name: str | None = None
    url: str | None = None
    enabled: bool | None = None
    ttl_seconds: int | None = Field(default=None, ge=60, le=86400)
    timeout_seconds: int | None = Field(default=None, ge=5, le=60)
    weight: float | None = Field(default=None, ge=0.2, le=2.5)
    reset_circuit_breaker: bool = False


def _repo(request: Request) -> Repository:
    return request.app.state.repo


def _analytics(request: Request) -> AnalyticsService:
    return AnalyticsService(request.app.state.repo)


def _brief(request: Request) -> BriefService:
    return BriefService(request.app.state.repo, _analytics(request))


@router.get("/", response_class=HTMLResponse)
def dashboard_home() -> HTMLResponse:
    return HTMLResponse(content=render_dashboard_html(embedded_data=None))


@router.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": "2.0.0"}


@router.get("/api/overview")
def api_overview(request: Request) -> dict[str, Any]:
    return _analytics(request).get_overview()


@router.get("/api/brief")
def api_brief(request: Request) -> dict[str, Any]:
    return _brief(request).generate_brief()


@router.get("/api/brief.md", response_class=PlainTextResponse)
def api_brief_md(request: Request) -> PlainTextResponse:
    md = render_brief_markdown(_brief(request).generate_brief())
    return PlainTextResponse(content=md, media_type="text/markdown; charset=utf-8")


@router.get("/api/analytics")
def api_analytics(request: Request, mode: str = Query(default="root", pattern="^(root|downstream)$")) -> dict[str, Any]:
    return _analytics(request).get_analytics(mode=mode)


@router.get("/api/deltas")
def api_deltas(request: Request) -> dict[str, Any]:
    return _analytics(request).get_deltas()


@router.get("/api/lead-times")
def api_lead_times(request: Request) -> dict[str, Any]:
    return _analytics(request).get_lead_times()


@router.get("/api/search")
def api_search(
    request: Request,
    q: str = Query(min_length=1, max_length=200),
    limit: int = Query(default=40, ge=1, le=200),
) -> dict[str, Any]:
    results = _repo(request).search_signals_fts(q, limit=limit)
    return {"query": q, "count": len(results), "results": results}


@router.get("/api/signals")
def api_signals(
    request: Request,
    level: str | None = None,
    min_score: int = Query(default=0, ge=0, le=100),
    pre_kev: bool | None = None,
    pre_certfr: bool | None = None,
    pre_cve: bool | None = None,
    pre_nvd: bool | None = None,
    reactivated: bool | None = None,
    vendor: str | None = None,
    q: str | None = None,
    limit: int = Query(default=150, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    items = _repo(request).list_signals(
        level=level,
        min_score=min_score,
        pre_kev=pre_kev,
        pre_certfr=pre_certfr,
        pre_cve=pre_cve,
        pre_nvd=pre_nvd,
        reactivated=reactivated,
        vendor=vendor,
        q=q,
        limit=limit,
        offset=offset,
    )
    return {"count": len(items), "signals": items}


@router.get("/api/signals/{signal_key:path}")
def api_signal_detail(request: Request, signal_key: str) -> dict[str, Any]:
    sig = _repo(request).get_signal(signal_key)
    if not sig:
        raise HTTPException(status_code=404, detail="Signal introuvable")
    return sig


@router.get("/api/clusters")
def api_clusters(
    request: Request,
    cluster_type: str | None = Query(default=None, pattern="^(root_component|downstream_vendor)$"),
    limit: int = Query(default=30, ge=1, le=100),
) -> dict[str, Any]:
    clusters = _repo(request).list_clusters(cluster_type=cluster_type, limit=limit)
    return {"count": len(clusters), "clusters": clusters}


@router.get("/api/sources")
def api_sources(request: Request) -> dict[str, Any]:
    repo = _repo(request)
    latest_runs = repo.get_latest_source_runs()
    cbs = repo.list_circuit_breakers()
    sources = []
    for s in repo.list_sources():
        item = dict(s)
        item["last_run"] = latest_runs.get(s["source_id"])
        item["circuit_breaker"] = cbs.get(s["source_id"])
        sources.append(item)
    return {"count": len(sources), "sources": sources}


@router.post("/api/sources", status_code=201)
def api_create_source(request: Request, body: SourceCreate) -> dict[str, Any]:
    repo = _repo(request)
    if repo.get_source(body.source_id):
        raise HTTPException(status_code=409, detail="Une source avec cet identifiant existe déjà")
    return repo.upsert_source(body.model_dump())


@router.patch("/api/sources/{source_id}")
def api_patch_source(request: Request, source_id: str, body: SourcePatch) -> dict[str, Any]:
    repo = _repo(request)
    if body.reset_circuit_breaker:
        repo.reset_circuit_breaker(source_id)
    updated = repo.update_source(source_id, body.model_dump(exclude={"reset_circuit_breaker"}))
    if not updated:
        raise HTTPException(status_code=404, detail="Source introuvable")
    return updated


@router.get("/api/watchlist")
def api_list_watchlist(request: Request) -> dict[str, Any]:
    items = _repo(request).list_watchlist()
    return {"count": len(items), "items": items}


@router.post("/api/watchlist", status_code=201)
def api_add_watchlist(request: Request, body: WatchlistCreate) -> dict[str, Any]:
    return _repo(request).add_watchlist_item(body.kind, body.pattern, body.label)


@router.delete("/api/watchlist/{item_id}")
def api_delete_watchlist(request: Request, item_id: int) -> dict[str, Any]:
    ok = _repo(request).delete_watchlist_item(item_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Entrée watchlist introuvable")
    return {"deleted": True, "id": item_id}


@router.post("/api/collect")
async def api_collect(request: Request, force_refresh: bool = False) -> dict[str, Any]:
    svc = CollectorService(request.app.state.settings, _repo(request))
    return await svc.run_collection(force_refresh=force_refresh)


@router.get("/api/feed/imminent.xml")
def api_feed_imminent(request: Request, include_emergent: bool = False) -> Response:
    sigs = _repo(request).list_signals(limit=200)
    xml_body = build_rss_feed(
        sigs,
        link=request.app.state.settings.base_url or str(request.base_url).rstrip("/"),
        min_level="Émergent" if include_emergent else "Imminent",
    )
    return Response(content=xml_body, media_type="application/rss+xml; charset=utf-8")


@router.get("/api/export.json")
def api_export_json(request: Request) -> Response:
    signals = _repo(request).list_signals(limit=1000)
    payload = {
        "overview": _analytics(request).get_overview(),
        "signals": signals,
    }
    return Response(
        content=json.dumps(payload, ensure_ascii=False, indent=2),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="vigisignal_export.json"'},
    )


@router.get("/api/export.csv")
def api_export_csv(request: Request) -> Response:
    signals = _repo(request).list_signals(limit=1000)
    buf = io.StringIO()
    writer = csv.writer(buf, delimiter=";")
    writer.writerow(
        [
            "signal_key",
            "cve_id",
            "score",
            "level",
            "root_vendor",
            "root_product",
            "root_cpe",
            "root_purl",
            "downstream_vendors",
            "cvss_score",
            "epss_score",
            "epss_delta_7d",
            "is_pre_kev",
            "is_pre_certfr",
            "is_pre_cve",
            "age_days",
            "age_decay_applied",
            "reactivated_legacy",
            "sources",
            "title",
        ]
    )
    for s in signals:
        writer.writerow(
            [
                s["signal_key"],
                s.get("cve_id") or "",
                s["score"],
                s["level"],
                s.get("root_vendor") or "",
                s.get("root_product") or "",
                s.get("root_cpe") or "",
                s.get("root_purl") or "",
                ",".join(s.get("downstream_vendors") or []),
                s.get("cvss_score") if s.get("cvss_score") is not None else "",
                s.get("epss_score") if s.get("epss_score") is not None else "",
                s.get("epss_delta_7d") if s.get("epss_delta_7d") is not None else "",
                int(s["is_pre_kev"]),
                int(s["is_pre_certfr"]),
                int(s["is_pre_cve"]),
                s["age_days"],
                int(s["age_decay_applied"]),
                int(s["reactivated_legacy"]),
                ",".join(s.get("sources") or []),
                s["title"],
            ]
        )
    return Response(
        content=buf.getvalue().encode("utf-8-sig"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="vigisignal_export.csv"'},
    )
