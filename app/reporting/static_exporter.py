"""Export 100 % autonome gratuit VigiSignal v3 : HTML offline sécurisé, Markdown, PDF et RSS.

Sécurité (audit #5 / 5.7) :
- Échappement JSON strict (`<` → `\\u003c`, `>` → `\\u003e`, `&` → `\\u0026`) pour empêcher toute sortie de `<script>`.
- ZÉRO watchlist incluse dans le bundle public GitHub Pages (pas de fuite de technologies cibles).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from app.alerting.rss import build_rss_feed
from app.config import Settings
from app.reporting.markdown_brief import render_brief_markdown
from app.reporting.pdf_exporter import export_brief_pdf
from app.services.metrics_service import MetricsService
from app.storage.v3_repository import V3Repository

TEMPLATE_PATH = Path(__file__).resolve().parent.parent / "web" / "templates" / "dashboard.html"


def _safe_json_for_script(obj: Any) -> str:
    raw = json.dumps(obj, ensure_ascii=False)
    return (
        raw.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def build_snapshot_bundle(repo: V3Repository, settings: Settings) -> dict[str, Any]:
    """Assemble le bundle public v3 (SANS watchlist privée) avec observations pour l'onglet Preuves."""
    metrics = MetricsService(
        repo,
        reference_stale_hours=settings.reference_stale_hours,
        max_llm_calls_per_day=settings.llm_max_calls_per_day,
        max_llm_daily_cost_usd=settings.llm_max_daily_cost_usd,
        monthly_budget_usd=settings.llm_monthly_budget_usd,
        active_model=settings.openrouter_model,
        active_provider="openrouter" if settings.openrouter_api_key else ("gemini" if settings.gemini_api_key else ("groq" if settings.groq_api_key else "disabled")),
    )
    health = metrics.get_health_report()
    trends = metrics.get_trends()
    finops = metrics.get_finops_report()

    early = repo.list_signals_v3(lane="early_signal", sort_by="changed", limit=200)
    confirmed = repo.list_signals_v3(lane="confirmed_exploited", sort_by="changed", limit=200)
    context = repo.list_signals_v3(lane="context", sort_by="changed", limit=250)

    counts = {
        "early_signal": len(repo.list_signals_v3(lane="early_signal", limit=2000)),
        "confirmed_exploited": len(repo.list_signals_v3(lane="confirmed_exploited", limit=2000)),
        "context": len(repo.list_signals_v3(lane="context", limit=2000)),
    }

    merged = early + confirmed + context
    # Joindre les observations (liens d'origine + diffs) pour les signaux prioritaires afin que le détail marche hors ligne
    priority_cves = [s["cve_id"] for s in (early + confirmed)[:150] if s.get("cve_id")]
    obs_map = repo.load_observations_for_cves(priority_cves, limit_per_cve=12)
    for s in merged:
        cid = s.get("cve_id")
        if cid and cid in obs_map:
            s["observations"] = obs_map[cid]
        else:
            s["observations"] = []

    return {
        "version": "3.0.0",
        "static_mode": True,
        "counts": counts,
        "health": health,
        "exec_summary": health.get("exec_summary"),
        "campaigns": health.get("campaigns"),
        "weekly_rssi": health.get("weekly_rssi"),
        "finops": finops,
        "trends": trends,
        "signals": merged,
    }


def render_dashboard_html(embedded_data: dict[str, Any] | None = None) -> str:
    template = TEMPLATE_PATH.read_text(encoding="utf-8")
    if embedded_data is None:
        injection = "window.__VIGISIGNAL_DATA__ = null;"
    else:
        payload = _safe_json_for_script(embedded_data)
        injection = f"window.__VIGISIGNAL_DATA__ = {payload};"
    return template.replace("/*__VIGISIGNAL_BOOTSTRAP__*/", injection)


def export_static_site(settings: Settings, repo: V3Repository, output_dir: Path | None = None) -> dict[str, Any]:
    out = Path(output_dir or settings.dist_dir)
    out.mkdir(parents=True, exist_ok=True)

    bundle = build_snapshot_bundle(repo, settings)
    html_text = render_dashboard_html(embedded_data=bundle)
    index_path = out / "index.html"
    index_path.write_text(html_text, encoding="utf-8")

    md_text = render_brief_markdown(bundle["signals"], bundle["health"])
    md_path = out / "synthese_vigisignal.md"
    md_path.write_text(md_text, encoding="utf-8")

    pdf_path = out / "synthese_vigisignal.pdf"
    pdf_ok = export_brief_pdf(bundle["signals"], bundle["health"], pdf_path, chrome_bin=settings.chrome_bin)

    rss_xml = build_rss_feed(
        bundle["signals"],
        link=settings.base_url or "https://jdulongc.github.io/vigisignal/",
        include_confirmed=False,
    )
    rss_path = out / "early.xml"
    rss_path.write_text(rss_xml, encoding="utf-8")

    return {
        "output_dir": str(out),
        "index_html": str(index_path),
        "index_html_bytes": index_path.stat().st_size,
        "brief_md": str(md_path),
        "brief_md_bytes": md_path.stat().st_size,
        "brief_pdf": str(pdf_path) if pdf_ok else None,
        "brief_pdf_bytes": pdf_path.stat().st_size if pdf_ok else 0,
        "rss_xml": str(rss_path),
        "rss_xml_bytes": rss_path.stat().st_size,
        "counts": bundle["counts"],
    }
