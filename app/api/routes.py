"""Routes FastAPI VigiSignal v3 sécurisées (API propre, auth mutations, anti-SSRF, anti-DoS)."""

from __future__ import annotations

import hmac
import json
import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, Response
from pydantic import BaseModel, Field

from app.alerting.rss import build_rss_feed
from app.reporting.markdown_brief import render_brief_markdown
from app.reporting.static_exporter import render_dashboard_html
from app.services.metrics_service import MetricsService
from app.services.pipeline_service import PipelineService
from app.storage.v3_repository import V3Repository

router = APIRouter()


class TriageUpdate(BaseModel):
    state: str = Field(pattern="^(new|relevant|noise|snoozed)$")
    snooze_conditions: list[str] = Field(default_factory=list)
    note: str = Field(default="", max_length=500)


class SourceTogglePatch(BaseModel):
    # Modification d'URL volontairement interdite via l'API (anti-SSRF 5.6).
    enabled: bool | None = None
    reset_circuit_breaker: bool = False


class WatchlistCreate(BaseModel):
    kind: str = Field(default="product", pattern="^(vendor|product|cve|keyword)$")
    pattern: str = Field(min_length=2, max_length=120)
    label: str = Field(default="", max_length=120)


def _repo(request: Request) -> V3Repository:
    return request.app.state.repo


def _metrics(request: Request) -> MetricsService:
    s = request.app.state.settings
    return MetricsService(
        request.app.state.repo,
        reference_stale_hours=s.reference_stale_hours,
        max_llm_calls_per_day=s.llm_max_calls_per_day,
        max_llm_daily_cost_usd=s.llm_max_daily_cost_usd,
        monthly_budget_usd=s.llm_monthly_budget_usd,
        active_model=s.openrouter_model,
        active_provider="openrouter" if s.openrouter_api_key else ("gemini" if s.gemini_api_key else ("groq" if s.groq_api_key else "disabled")),
    )


def _require_mutation_auth(request: Request) -> None:
    """Exige le jeton API si configuré, ou refuse toute mutation non-locale sans jeton."""
    expected = request.app.state.settings.api_token
    client_host = (request.client.host if request.client else "") or ""
    is_local = client_host in ("127.0.0.1", "::1", "localhost", "testclient")

    if expected:
        provided = request.headers.get("X-VigiSignal-Token") or ""
        auth_hdr = request.headers.get("Authorization") or ""
        if not provided and auth_hdr.lower().startswith("bearer "):
            provided = auth_hdr[7:].strip()
        if not provided or not hmac.compare_digest(provided, expected):
            raise HTTPException(status_code=401, detail="Jeton d'API requis ou invalide")
    elif not is_local:
        raise HTTPException(status_code=403, detail="Mutations réservées à l'hôte local (ou définir VIGISIGNAL_API_TOKEN)")


@router.get("/", response_class=HTMLResponse)
def dashboard_home() -> HTMLResponse:
    return HTMLResponse(content=render_dashboard_html(embedded_data=None))


@router.get("/api/health")
def health_ping() -> dict[str, str]:
    return {"status": "ok", "version": "3.0.0"}


@router.get("/api/v3/queue")
def api_v3_queue(
    request: Request,
    lane: str | None = Query(default=None, pattern="^(early_signal|confirmed_exploited|context)$"),
    q: str | None = Query(default=None, max_length=200),
    product: str | None = Query(default=None, max_length=120),
    exploitation: str | None = Query(default=None, pattern="^(confirmed|likely|poc|none|unknown)$"),
    source: str | None = Query(default=None, max_length=64),
    changed_only: bool = False,
    sort_by: str = Query(default="changed", pattern="^(changed|priority|epss|delta7)$"),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    repo = _repo(request)
    all_active = repo.list_signals_v3(limit=2000)
    counts = {"early_signal": 0, "confirmed_exploited": 0, "context": 0}
    changed_count = 0
    products: set[str] = set()
    for s in all_active:
        counts[s["lane"]] = counts.get(s["lane"], 0) + 1
        if s.get("changes_since_last_run"):
            changed_count += 1
        pn = s["product"].get("name")
        if pn and pn != "Non identifié":
            products.add(pn)

    items = repo.list_signals_v3(
        lane=lane,
        q=q,
        product=product,
        exploitation=exploitation,
        source=source,
        changed_only=changed_only,
        sort_by=sort_by,
        limit=limit,
        offset=offset,
    )
    return {
        "counts": counts,
        "changed_count": changed_count,
        "total_returned": len(items),
        "products": sorted(products)[:150],
        "exec_summary": repo.get_latest_exec_summary(),
        "signals": items,
    }


@router.get("/api/v3/signals/{signal_key:path}")
def api_v3_signal_detail(request: Request, signal_key: str) -> dict[str, Any]:
    sig = _repo(request).get_signal_v3(signal_key)
    if not sig:
        raise HTTPException(status_code=404, detail="Signal introuvable")
    return sig


@router.post("/api/v3/triage/{signal_key:path}", dependencies=[Depends(_require_mutation_auth)])
def api_v3_triage(request: Request, signal_key: str, body: TriageUpdate) -> dict[str, Any]:
    repo = _repo(request)
    sig = repo.get_signal_v3(signal_key)
    if not sig:
        raise HTTPException(status_code=404, detail="Signal introuvable")
    snoozed_state = {}
    if body.state == "snoozed":
        snoozed_state = {
            "kev_state": sig["status_refs"]["kev"]["state"],
            "epss_value": sig["status_refs"]["epss"].get("value"),
            "lane": sig["lane"],
        }
    return repo.upsert_triage(
        signal_key=signal_key,
        state=body.state,
        snooze_conditions=body.snooze_conditions or ["kev", "new_poc", "epss_delta>0.1", "lane_promoted", "advisory_modified"],
        snoozed_state=snoozed_state,
        note=body.note,
    )


@router.get("/api/v3/health")
def api_v3_health(request: Request) -> dict[str, Any]:
    return _metrics(request).get_health_report()


@router.get("/api/v3/trends")
def api_v3_trends(
    request: Request,
    days: int = Query(default=14, ge=7, le=90),
) -> dict[str, Any]:
    return _metrics(request).get_trends(window_days=days)


@router.get("/api/v3/finops")
def api_v3_finops(
    request: Request,
    days: int = Query(default=30, ge=7, le=90),
) -> dict[str, Any]:
    return _metrics(request).get_finops_report(days=days)


@router.get("/api/v3/brief.md", response_class=PlainTextResponse)
def api_v3_brief_md(request: Request) -> PlainTextResponse:
    repo = _repo(request)
    health = _metrics(request).get_health_report()
    signals = repo.list_signals_v3(limit=500)
    md = render_brief_markdown(signals=signals, health=health)
    return PlainTextResponse(content=md, media_type="text/markdown; charset=utf-8")


@router.get("/api/v3/feed/early.xml")
def api_v3_feed_early(request: Request, include_confirmed: bool = False) -> Response:
    sigs = _repo(request).list_signals_v3(limit=300)
    xml_body = build_rss_feed(
        sigs,
        link=request.app.state.settings.base_url or str(request.base_url).rstrip("/"),
        include_confirmed=include_confirmed,
    )
    return Response(content=xml_body, media_type="application/rss+xml; charset=utf-8")


@router.get("/api/v3/export.json")
def api_v3_export_json(request: Request) -> Response:
    """Export JSON public (volontairement SANS watchlist privée)."""
    repo = _repo(request)
    payload = {
        "health": _metrics(request).get_health_report(),
        "signals": repo.list_signals_v3(limit=1000),
    }
    return Response(
        content=json.dumps(payload, ensure_ascii=False, indent=2),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="vigisignal_v3_export.json"'},
    )


@router.patch("/api/v3/sources/{source_id}", dependencies=[Depends(_require_mutation_auth)])
def api_v3_patch_source(request: Request, source_id: str, body: SourceTogglePatch) -> dict[str, Any]:
    repo = _repo(request)
    if body.reset_circuit_breaker:
        repo.reset_circuit_breaker(source_id)
    updated = repo.update_source(source_id, {"enabled": body.enabled} if body.enabled is not None else {})
    if not updated:
        raise HTTPException(status_code=404, detail="Source introuvable")
    return updated


@router.get("/api/v3/watchlist", dependencies=[Depends(_require_mutation_auth)])
def api_v3_list_watchlist(request: Request) -> dict[str, Any]:
    items = _repo(request).list_watchlist()
    return {"count": len(items), "items": items}


@router.post("/api/v3/watchlist", status_code=201, dependencies=[Depends(_require_mutation_auth)])
def api_v3_add_watchlist(request: Request, body: WatchlistCreate) -> dict[str, Any]:
    return _repo(request).add_watchlist_item(body.kind, body.pattern, body.label)


@router.delete("/api/v3/watchlist/{item_id}", dependencies=[Depends(_require_mutation_auth)])
def api_v3_delete_watchlist(request: Request, item_id: int) -> dict[str, Any]:
    ok = _repo(request).delete_watchlist_item(item_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Entrée watchlist introuvable")
    return {"deleted": True, "id": item_id}


@router.post("/api/v3/collect", dependencies=[Depends(_require_mutation_auth)])
async def api_v3_collect(request: Request, force_refresh: bool = False) -> dict[str, Any]:
    now_mono = time.monotonic()
    cooldown = float(request.app.state.settings.collect_cooldown_seconds)
    if now_mono < float(getattr(request.app.state, "collect_lock_until", 0.0)):
        raise HTTPException(status_code=429, detail="Collecte déjà exécutée récemment (cooldown actif)")
    request.app.state.collect_lock_until = now_mono + cooldown
    svc = PipelineService(request.app.state.settings, _repo(request))
    return await svc.run_collection(force_refresh=force_refresh)
