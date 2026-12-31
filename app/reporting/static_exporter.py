"""Export 100% autonome gratuit : HTML interactif offline, Markdown FR, PDF et flux RSS statique."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from app.alerting.rss import build_rss_feed
from app.config import Settings
from app.reporting.markdown_brief import render_brief_markdown
from app.reporting.pdf_exporter import export_brief_pdf
from app.services.analytics_service import AnalyticsService
from app.services.brief_service import BriefService
from app.storage.repositories import Repository

TEMPLATE_PATH = Path(__file__).resolve().parent.parent / "web" / "templates" / "dashboard.html"


def build_snapshot_bundle(repo: Repository) -> dict[str, Any]:
    """Assemble toutes les données nécessaires au dashboard HTML autonome."""
    analytics = AnalyticsService(repo)
    brief_svc = BriefService(repo, analytics)
    latest_runs = repo.get_latest_source_runs()
    cbs = repo.list_circuit_breakers()
    sources = []
    for s in repo.list_sources():
        item = dict(s)
        item["last_run"] = latest_runs.get(s["source_id"])
        item["circuit_breaker"] = cbs.get(s["source_id"])
        sources.append(item)

    all_sigs = repo.list_signals(limit=1500)
    top_by_score = all_sigs[:350]
    seen_keys = {s["signal_key"] for s in top_by_score}
    newest = sorted(
        all_sigs,
        key=lambda s: str(s.get("first_seen_at") or s.get("first_published_at") or ""),
        reverse=True,
    )
    merged_signals = list(top_by_score)
    for s in newest:
        if s["signal_key"] not in seen_keys:
            merged_signals.append(s)
            seen_keys.add(s["signal_key"])
        if len(merged_signals) >= 480:
            break

    return {
        "static_mode": True,
        "overview": analytics.get_overview(),
        "brief": brief_svc.generate_brief(),
        "analytics_root": analytics.get_analytics(mode="root"),
        "analytics_downstream": analytics.get_analytics(mode="downstream"),
        "deltas": analytics.get_deltas(),
        "lead_times": analytics.get_lead_times(),
        "signals": merged_signals,
        "clusters_root": repo.list_clusters("root_component", limit=30),
        "clusters_downstream": repo.list_clusters("downstream_vendor", limit=30),
        "sources": sources,
        "watchlist": repo.list_watchlist(),
    }


def render_dashboard_html(embedded_data: dict[str, Any] | None = None) -> str:
    template = TEMPLATE_PATH.read_text(encoding="utf-8")
    if embedded_data is None:
        injection = "window.__VIGISIGNAL_DATA__ = null;"
    else:
        payload = json.dumps(embedded_data, ensure_ascii=False).replace("</script>", "<\\/script>")
        injection = f"window.__VIGISIGNAL_DATA__ = {payload};"
    return template.replace("/*__VIGISIGNAL_BOOTSTRAP__*/", injection)


def export_static_site(settings: Settings, repo: Repository, output_dir: Path | None = None) -> dict[str, Any]:
    out = Path(output_dir or settings.dist_dir)
    out.mkdir(parents=True, exist_ok=True)

    bundle = build_snapshot_bundle(repo)
    html_text = render_dashboard_html(embedded_data=bundle)
    index_path = out / "index.html"
    index_path.write_text(html_text, encoding="utf-8")

    md_text = render_brief_markdown(bundle["brief"])
    md_path = out / "synthese_vigisignal.md"
    md_path.write_text(md_text, encoding="utf-8")

    pdf_path = out / "synthese_vigisignal.pdf"
    pdf_ok = export_brief_pdf(bundle["brief"], pdf_path, chrome_bin=settings.chrome_bin)

    rss_xml = build_rss_feed(
        bundle["signals"],
        link=settings.base_url or "https://vigisignal.local/",
        min_level="Imminent",
    )
    rss_path = out / "imminent.xml"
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
    }
