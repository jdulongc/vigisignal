"""Enrichissement EPSS complet via le CSV quotidien FIRST.org + historique local SQLite.

Corrige les constats 1.6 et 1.7 de l'audit :
- Enrichit TOUTES les CVE actives via le fichier quotidien `epss_scores-current.csv.gz`
  (plus de plafond à 320 CVE ni de priorité circulaire sur les CVE déjà connues).
- Stocke l'historique dans `epss_history(cve_id, score_date, epss, percentile, model_version)`.
- Télécharge automatiquement J-7 (et J-30 si manquant) pour obtenir de vrais deltas par date.
- Calcule Δ7j et Δ30j strictement par date calendaire (jamais par index `len - 8`).
- Détecte tout changement de modèle EPSS (version OU dérive médiane globale de distribution).
"""

from __future__ import annotations

import csv
import gzip
import io
import logging
import statistics
from datetime import date, timedelta
from typing import Any

from app.collectors.http_client import ResilientAsyncHttpClient

logger = logging.getLogger(__name__)


def parse_epss_csv_gz(
    blob: bytes,
    target_cves: set[str] | None = None,
) -> tuple[str | None, str | None, list[tuple[str, str, float, float, str | None]]]:
    """Stream-parse un fichier `epss_scores-YYYY-MM-DD.csv.gz`.

    Retourne `(score_date, model_version, rows)` où chaque ligne est
    `(cve_id, score_date, epss, percentile, model_version)`.
    """
    model_version: str | None = None
    score_date: str | None = None
    rows: list[tuple[str, str, float, float, str | None]] = []

    with gzip.GzipFile(fileobj=io.BytesIO(blob), mode="rb") as gz:
        text_stream = io.TextIOWrapper(gz, encoding="utf-8", errors="ignore")
        first_line = text_stream.readline().strip()
        if first_line.startswith("#"):
            # ex. #model_version:v2026.06.15,score_date:2027-01-01T12:00:21Z
            for part in first_line[1:].split(","):
                if ":" in part:
                    k, v = part.split(":", 1)
                    kl = k.strip().lower()
                    vs = v.strip()
                    if kl == "model_version":
                        model_version = vs
                    elif kl == "score_date":
                        score_date = vs[:10]
            reader = csv.reader(text_stream)
            _header = next(reader, None)
        else:
            reader = csv.reader(io.StringIO(first_line + "\n" + text_stream.read()))
            header = next(reader, None)
            if header and header[0].upper().startswith("CVE-"):
                # Pas d'en-tête : première ligne déjà une donnée
                pass

        effective_date = score_date or date.today().isoformat()
        targets = {c.upper() for c in target_cves} if target_cves is not None else None

        for rec in reader:
            if len(rec) < 3:
                continue
            cve = rec[0].strip().upper()
            if not cve.startswith("CVE-"):
                continue
            if targets is not None and cve not in targets:
                continue
            try:
                epss_val = float(rec[1])
                pct_val = float(rec[2])
            except ValueError:
                continue
            if not (0.0 <= epss_val <= 1.0):
                continue
            if not (0.0 <= pct_val <= 1.0):
                pct_val = max(0.0, min(1.0, pct_val))
            rows.append((cve, effective_date, round(epss_val, 5), round(pct_val, 5), model_version))

    return score_date, model_version, rows


def compute_deltas_by_date(
    history_rows: list[dict[str, Any]],
    *,
    as_of_date: str | None = None,
    current_model: str | None = None,
) -> dict[str, Any]:
    """Calcule `epss_value`, `epss_delta_7d`, `epss_delta_30d` par date calendaire.

    Neutralise les deltas lorsqu'un changement de `model_version` survient entre la
    date de référence et la date courante.
    """
    if not history_rows:
        return {
            "epss_value": None,
            "epss_percentile": None,
            "epss_delta_7d": None,
            "epss_delta_30d": None,
            "epss_as_of": None,
            "epss_state": "not_fetched",
            "epss_series": [],
            "model_version": current_model,
            "model_changed": False,
        }

    # Dédupliquer et trier chronologiquement par score_date
    by_date: dict[str, dict[str, Any]] = {}
    for r in history_rows:
        sd = str(r.get("score_date") or "")[:10]
        if not sd:
            continue
        by_date[sd] = r
    dates_sorted = sorted(by_date.keys())
    if not dates_sorted:
        return {
            "epss_value": None,
            "epss_percentile": None,
            "epss_delta_7d": None,
            "epss_delta_30d": None,
            "epss_as_of": None,
            "epss_state": "not_fetched",
            "epss_series": [],
            "model_version": current_model,
            "model_changed": False,
        }

    latest_date_str = dates_sorted[-1]
    latest = by_date[latest_date_str]
    latest_val = float(latest["epss"])
    latest_pct = float(latest.get("percentile") or 0.0)
    latest_model = latest.get("model_version") or current_model

    try:
        latest_d = date.fromisoformat(latest_date_str)
    except ValueError:
        latest_d = None

    def _closest_before(target_days: int, tolerance: int = 3) -> dict[str, Any] | None:
        if latest_d is None:
            return None
        target = latest_d - timedelta(days=target_days)
        best: tuple[int, dict[str, Any]] | None = None
        for sd in dates_sorted[:-1]:
            try:
                cur_d = date.fromisoformat(sd)
            except ValueError:
                continue
            gap = abs((cur_d - target).days)
            if gap <= tolerance:
                if best is None or gap < best[0]:
                    best = (gap, by_date[sd])
        return best[1] if best else None

    ref7 = _closest_before(7, tolerance=3)
    ref30 = _closest_before(30, tolerance=5)

    model_changed = False
    d7: float | None = None
    if ref7 is not None:
        rm7 = ref7.get("model_version")
        if latest_model and rm7 and latest_model != rm7:
            model_changed = True
            d7 = None
        else:
            d7 = round(latest_val - float(ref7["epss"]), 5)

    d30: float | None = None
    if ref30 is not None:
        rm30 = ref30.get("model_version")
        if latest_model and rm30 and latest_model != rm30:
            model_changed = True
            d30 = None
        else:
            d30 = round(latest_val - float(ref30["epss"]), 5)

    # État fraîcheur
    state = "ok"
    if as_of_date and latest_d is not None:
        try:
            ref_d = date.fromisoformat(as_of_date[:10])
            if (ref_d - latest_d).days >= 3:
                state = "stale"
        except ValueError:
            pass

    series = [{"date": sd, "epss": round(float(by_date[sd]["epss"]), 5)} for sd in dates_sorted[-15:]]
    return {
        "epss_value": latest_val,
        "epss_percentile": latest_pct,
        "epss_delta_7d": d7,
        "epss_delta_30d": d30,
        "epss_as_of": latest_date_str,
        "epss_state": state,
        "epss_series": series,
        "model_version": latest_model,
        "model_changed": model_changed,
    }


def detect_distribution_shift(metrics_by_cve: dict[str, dict[str, Any]], threshold: float = 0.03) -> bool:
    """Détecte un changement de modèle EPSS par saut global de la médiane des Δ7j."""
    d7s = [
        float(m["epss_delta_7d"])
        for m in metrics_by_cve.values()
        if m.get("epss_delta_7d") is not None
    ]
    if len(d7s) < 50:
        return False
    return abs(statistics.median(d7s)) >= threshold


async def sync_epss_bulk_and_compute(
    client: ResilientAsyncHttpClient,
    repo: Any,
    target_cves: list[str],
    *,
    bulk_url: str,
    history_base_url: str,
    allowed_hosts: list[str],
    run_date: date,
    force_refresh: bool = False,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    """Synchronise le CSV quotidien EPSS (+ J-7/J-30 si absents) et calcule les deltas par date."""
    unique_cves = {c.upper() for c in target_cves if isinstance(c, str) and c.upper().startswith("CVE-")}
    status_info: dict[str, Any] = {
        "status": "ok",
        "mode": "bulk_csv",
        "score_date": None,
        "model_version": None,
        "rows_saved": 0,
        "backfilled_dates": [],
        "model_shifted": False,
        "rate_limited": False,
        "error": None,
    }
    if not unique_cves:
        return {}, status_info

    today_str = run_date.isoformat()
    have_today = repo.has_epss_date(today_str, min_rows=min(20, len(unique_cves)))
    if force_refresh or not have_today:
        res = await client.fetch_bytes(
            source_id="first_epss",
            url=bulk_url,
            timeout_seconds=30.0,
            allowed_hosts=allowed_hosts,
            respect_circuit_breaker=True,
        )
        if res.ok and res.content_bytes:
            try:
                sdate, mver, rows = parse_epss_csv_gz(res.content_bytes, target_cves=unique_cves)
                if rows:
                    repo.upsert_epss_history(rows)
                    status_info["score_date"] = sdate or today_str
                    status_info["model_version"] = mver
                    status_info["rows_saved"] += len(rows)
            except Exception as exc:
                logger.warning("EPSS bulk CSV parse error: %s", exc)
                status_info["status"] = "error"
                status_info["error"] = f"parse_error: {exc}"
        else:
            status_info["status"] = "rate_limited" if res.rate_limited else "stale"
            status_info["rate_limited"] = res.rate_limited
            status_info["error"] = res.error

    # Déterminer la date de référence la plus récente effectivement présente
    latest_date_str = status_info["score_date"] or repo.get_latest_epss_date() or today_str
    status_info["score_date"] = latest_date_str
    try:
        latest_d = date.fromisoformat(latest_date_str[:10])
    except ValueError:
        latest_d = run_date

    # Backfill automatique de J-7 (et J-30) depuis les archives officielles FIRST/Empirical
    for days_back in (7, 30):
        ref_date_str = (latest_d - timedelta(days=days_back)).isoformat()
        if repo.has_epss_date_near(ref_date_str, tolerance_days=2, min_rows=min(20, len(unique_cves))):
            continue
        hist_url = f"{history_base_url.rstrip('/')}/epss_scores-{ref_date_str}.csv.gz"
        hres = await client.fetch_bytes(
            source_id="first_epss",
            url=hist_url,
            timeout_seconds=25.0,
            allowed_hosts=allowed_hosts,
            respect_circuit_breaker=False,
        )
        if hres.ok and hres.content_bytes:
            try:
                _sd, _mv, hrows = parse_epss_csv_gz(hres.content_bytes, target_cves=unique_cves)
                if hrows:
                    repo.upsert_epss_history(hrows)
                    status_info["backfilled_dates"].append(ref_date_str)
                    status_info["rows_saved"] += len(hrows)
            except Exception as exc:
                logger.warning("EPSS J-%d CSV parse error: %s", days_back, exc)

    # Charger l'historique groupé pour toutes les CVE ciblées et calculer les deltas par date
    history_grouped = repo.load_epss_history_grouped(sorted(unique_cves))
    out: dict[str, dict[str, Any]] = {}
    any_model_changed = False
    for cve in unique_cves:
        m = compute_deltas_by_date(
            history_grouped.get(cve, []),
            as_of_date=today_str,
            current_model=status_info["model_version"],
        )
        if m["model_changed"]:
            any_model_changed = True
        out[cve] = m

    dist_shift = detect_distribution_shift(out)
    if any_model_changed or dist_shift:
        status_info["model_shifted"] = True
        if dist_shift:
            # Neutraliser tous les deltas si la distribution globale a sauté (saut de modèle silencieux)
            for m in out.values():
                m["epss_delta_7d"] = None
                m["epss_delta_30d"] = None
                m["model_changed"] = True

    if status_info["status"] != "ok" and any(m["epss_state"] == "ok" for m in out.values()):
        status_info["status"] = "stale"
    return out, status_info
