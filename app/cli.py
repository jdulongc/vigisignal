"""Interface en ligne de commande VigiSignal v3."""

from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path

import uvicorn

from app.alerting.dispatcher import AlertDispatcher
from app.collectors.registry import load_sources_yaml
from app.config import get_settings
from app.reporting.static_exporter import export_static_site
from app.services.metrics_service import MetricsService
from app.services.pipeline_service import PipelineService
from app.storage.database import Database
from app.storage.v3_repository import V3Repository


def _bootstrap():
    settings = get_settings()
    db = Database(settings.db_path)
    repo = V3Repository(db)
    if settings.sources_yaml.exists():
        repo.sync_sources_from_yaml(load_sources_yaml(settings.sources_yaml))
    return settings, db, repo


def cmd_collect(args: argparse.Namespace) -> None:
    settings, _, repo = _bootstrap()
    svc = PipelineService(settings, repo)
    report = asyncio.run(svc.run_collection(force_refresh=args.force, skip_llm=args.no_llm))
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return
    print(f"=== VigiSignal v3 — Collecte {report['run_id']} (règles {report['rules_version']} · {report['rules_hash']}) ===")
    print(
        f"Durée : {report['duration_ms'] / 1000:.2f} s | "
        f"Sources OK : {report['sources_ok']}/{report['sources_total']} "
        f"(dégradées : {report['sources_degraded']}, 429 : {report['sources_rate_limited']}, erreurs : {report['sources_error']}, cache : {report['sources_cached']})"
    )
    print(
        f"KEV complet : {report['kev_catalog_size']} CVE | "
        f"EPSS ({report['epss_info'].get('status')}, date={report['epss_info'].get('score_date')}, "
        f"modèle={report['epss_info'].get('model_version')}, saut={report['epss_info'].get('model_shifted')})"
    )
    print(
        f"Observations : +{report['observations']['inserted']} nouv., "
        f"{report['observations']['updated_versions']} modifiées (diffs), "
        f"{report['observations']['unchanged']} inchangées"
    )
    print(f"Files : {report['lanes']} | Total actifs : {report['signals_total']}")
    print(f"Fraîcheur références : {report['reference_freshness']}")
    if report["llm"]["enabled"]:
        lm = report["llm"]
        print(
            f"LLM ({lm['provider']} / {lm.get('model') or 'n/a'}) : "
            f"exec={lm.get('exec_summary_status', 'n/a')} | "
            f"diffs={lm.get('diffs_qualified', 0)} | "
            f"contra={lm.get('contradictions_found', 0)}/{lm.get('contradictions_checked', 0)} | "
            f"camp={lm.get('campaigns_count', 0)} ({lm.get('campaigns_status', 'n/a')}) | "
            f"signaux={lm['generated']}+{lm['cached']}c | "
            f"extract={lm.get('extractions_generated', 0)}+{lm.get('extractions_cached', 0)}c | "
            f"soc={lm.get('playbooks_generated', 0)}+{lm.get('playbooks_cached', 0)}c | "
            f"rssi={lm.get('weekly_rssi_status', 'n/a')} | "
            f"quota={lm.get('calls_today', 0)}/{lm.get('max_per_day', 250)} | "
            f"cost_run=${lm.get('run_cost_usd', 0.0):.5f} | "
            f"today=${lm.get('today_cost_usd', 0.0):.5f}/${lm.get('max_daily_cost_usd', 0.50):.2f}"
        )
    for r in sorted(report["source_runs"], key=lambda x: x["duration_ms"], reverse=True):
        flag = "CACHE" if r["cached_304"] else r["status"].upper()
        err = f" — {r['error']}" if r.get("error") else ""
        pe = f" pe={r['parse_errors']}" if r.get("parse_errors") else ""
        print(
            f"  [{flag:12s}] {r['source_id']:20s} HTTP={str(r.get('http_status') or '-'):>3s} "
            f"items={r['items_fetched']:4d}{pe}  {r['duration_ms']:5d} ms{err}"
        )


def cmd_replay(args: argparse.Namespace) -> None:
    settings, _, repo = _bootstrap()
    svc = PipelineService(settings, repo)
    res = svc.replay(args.run_id)
    print(json.dumps(res, ensure_ascii=False, indent=2))


def cmd_export_static(args: argparse.Namespace) -> None:
    settings, _, repo = _bootstrap()
    out_dir = Path(args.output) if args.output else settings.dist_dir
    res = export_static_site(settings, repo, output_dir=out_dir)
    print(json.dumps(res, ensure_ascii=False, indent=2))


def cmd_alert(args: argparse.Namespace) -> None:
    """Diffuse les alertes sur transition d'état. Webhooks lus UNIQUEMENT via variables d'environnement."""
    settings, _, repo = _bootstrap()
    dispatcher = AlertDispatcher(settings, repo)
    res = dispatcher.dispatch(dry_run=args.dry_run)
    print(json.dumps(res, ensure_ascii=False, indent=2))


def cmd_migrate(_args: argparse.Namespace) -> None:
    _, db, _ = _bootstrap()
    print("Migrations appliquées :", db.applied_migrations())


def cmd_doctor(_args: argparse.Namespace) -> None:
    settings, db, repo = _bootstrap()
    metrics = MetricsService(repo, reference_stale_hours=settings.reference_stale_hours)
    health = metrics.get_health_report()
    print(
        json.dumps(
            {
                "db_path": str(settings.db_path),
                "migrations": db.applied_migrations(),
                "chrome_available": Path(settings.chrome_bin).exists(),
                "kev_catalog_size": health["kev_catalog_size"],
                "latest_epss_date": health["latest_epss_date"],
                "sources_summary": health["sources_summary"],
                "banners": health["banners"],
            },
            ensure_ascii=False,
            indent=2,
        )
    )


def cmd_serve(args: argparse.Namespace) -> None:
    uvicorn.run("app.api.main:app", host=args.host, port=args.port, reload=args.reload)


def main() -> None:
    parser = argparse.ArgumentParser(prog="vigisignal", description="VigiSignal v3 CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_col = sub.add_parser("collect", help="Exécuter le pipeline asynchrone VigiSignal v3")
    p_col.add_argument("--force", action="store_true", help="Ignorer le cache HTTP TTL/ETag")
    p_col.add_argument("--no-llm", action="store_true", help="Désactiver le résumeur IA sur ce run")
    p_col.add_argument("--json", action="store_true", help="Sortie JSON")
    p_col.set_defaults(func=cmd_collect)

    p_rep = sub.add_parser("replay", help="Rejouer déterministement un run passé depuis son manifest")
    p_rep.add_argument("--run-id", required=True, help="Identifiant du run à rejouer")
    p_rep.set_defaults(func=cmd_replay)

    p_exp = sub.add_parser("export-static", help="Générer le dashboard HTML autonome, Markdown, PDF et RSS")
    p_exp.add_argument("--output", default=None, help="Répertoire de sortie (défaut: dist/)")
    p_exp.set_defaults(func=cmd_export_static)

    p_al = sub.add_parser("alert", help="Diffuser les alertes sur transition d'état (webhooks par env vars)")
    p_al.add_argument("--dry-run", action="store_true")
    p_al.set_defaults(func=cmd_alert)

    p_mig = sub.add_parser("migrate", help="Appliquer les migrations SQLite")
    p_mig.set_defaults(func=cmd_migrate)

    p_doc = sub.add_parser("doctor", help="Diagnostic de l'installation et de la base")
    p_doc.set_defaults(func=cmd_doctor)

    p_srv = sub.add_parser("serve", help="Démarrer le serveur web FastAPI (127.0.0.1 par défaut)")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8000)
    p_srv.add_argument("--reload", action="store_true")
    p_srv.set_defaults(func=cmd_serve)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
