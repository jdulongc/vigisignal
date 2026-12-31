"""Interface en ligne de commande VigiSignal v2."""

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
from app.services.analytics_service import AnalyticsService
from app.services.collector_service import CollectorService
from app.storage.database import Database
from app.storage.repositories import Repository


def _bootstrap():
    settings = get_settings()
    db = Database(settings.db_path)
    repo = Repository(db)
    if settings.sources_yaml.exists():
        repo.sync_sources_from_yaml(load_sources_yaml(settings.sources_yaml))
    return settings, db, repo


def cmd_collect(args: argparse.Namespace) -> None:
    settings, _, repo = _bootstrap()
    svc = CollectorService(settings, repo)
    report = asyncio.run(svc.run_collection(force_refresh=args.force))
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return
    print(f"=== VigiSignal v2 — Collecte {report['run_id']} ===")
    print(
        f"Durée : {report['duration_ms'] / 1000:.2f} s | "
        f"Sources OK : {report['sources_ok']}/{report['sources_total']} "
        f"(cache 304/TTL : {report['sources_cached']}, erreurs : {report['sources_error']})"
    )
    print(
        f"Items collectés : {report['raw_items_collected']} | "
        f"Signaux actifs : {report['signals_total']}"
    )
    print(f"Niveaux : {report['levels']}")
    for r in sorted(report["source_runs"], key=lambda x: x["duration_ms"], reverse=True):
        flag = "CACHE" if r["cached_304"] else r["status"].upper()
        err = f" — {r['error']}" if r.get("error") else ""
        print(
            f"  [{flag:12s}] {r['source_id']:20s} HTTP={str(r.get('http_status') or '-'):>3s} "
            f"items={r['items_fetched']:3d}  {r['duration_ms']:5d} ms{err}"
        )


def cmd_export_static(args: argparse.Namespace) -> None:
    settings, _, repo = _bootstrap()
    out_dir = Path(args.output) if args.output else settings.dist_dir
    res = export_static_site(settings, repo, output_dir=out_dir)
    print(json.dumps(res, ensure_ascii=False, indent=2))


def cmd_alert(args: argparse.Namespace) -> None:
    settings, _, repo = _bootstrap()
    dispatcher = AlertDispatcher(settings, repo)
    extra = {}
    if args.slack:
        extra["slack"] = args.slack
    if args.teams:
        extra["teams"] = args.teams
    if args.discord:
        extra["discord"] = args.discord
    if args.webhook:
        extra["generic"] = args.webhook
    res = dispatcher.dispatch(min_score=args.min_score, dry_run=args.dry_run, extra_targets=extra)
    print(json.dumps(res, ensure_ascii=False, indent=2))


def cmd_migrate(_args: argparse.Namespace) -> None:
    _, db, _ = _bootstrap()
    print("Migrations appliquées :", db.applied_migrations())


def cmd_doctor(_args: argparse.Namespace) -> None:
    settings, db, repo = _bootstrap()
    analytics = AnalyticsService(repo)
    ov = analytics.get_overview()
    print(
        json.dumps(
            {
                "db_path": str(settings.db_path),
                "migrations": db.applied_migrations(),
                "chrome_available": Path(settings.chrome_bin).exists(),
                "overview": ov,
            },
            ensure_ascii=False,
            indent=2,
        )
    )


def cmd_serve(args: argparse.Namespace) -> None:
    uvicorn.run("app.api.main:app", host=args.host, port=args.port, reload=args.reload)


def main() -> None:
    parser = argparse.ArgumentParser(prog="vigisignal", description="VigiSignal v2 CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_col = sub.add_parser("collect", help="Exécuter une collecte asynchrone multi-sources")
    p_col.add_argument("--force", action="store_true", help="Ignorer le cache HTTP TTL/ETag")
    p_col.add_argument("--json", action="store_true", help="Sortie JSON")
    p_col.set_defaults(func=cmd_collect)

    p_exp = sub.add_parser("export-static", help="Générer le dashboard HTML autonome, Markdown, PDF et RSS")
    p_exp.add_argument("--output", default=None, help="Répertoire de sortie (défaut: dist/)")
    p_exp.set_defaults(func=cmd_export_static)

    p_al = sub.add_parser("alert", help="Diffuser les alertes webhooks dédupliquées")
    p_al.add_argument("--min-score", type=int, default=58)
    p_al.add_argument("--dry-run", action="store_true")
    p_al.add_argument("--slack", default=None)
    p_al.add_argument("--teams", default=None)
    p_al.add_argument("--discord", default=None)
    p_al.add_argument("--webhook", default=None)
    p_al.set_defaults(func=cmd_alert)

    p_mig = sub.add_parser("migrate", help="Appliquer les migrations SQLite")
    p_mig.set_defaults(func=cmd_migrate)

    p_doc = sub.add_parser("doctor", help="Diagnostic de l'installation et de la base")
    p_doc.set_defaults(func=cmd_doctor)

    p_srv = sub.add_parser("serve", help="Démarrer le serveur web FastAPI")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8000)
    p_srv.add_argument("--reload", action="store_true")
    p_srv.set_defaults(func=cmd_serve)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
