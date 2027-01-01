"""Repository SQLite centralisé pour VigiSignal v2."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any

from app.storage.database import Database, sanitize_fts5_query, utc_now_iso


def _json_dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _json_loads(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except Exception:
        return default


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    s = value.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _row_to_signal(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "signal_key": row["signal_key"],
        "cve_id": row["cve_id"],
        "title": row["title"],
        "summary": row["summary"],
        "score": row["score"],
        "level": row["level"],
        "emergence_score": row["emergence_score"],
        "intrinsic_score": row["intrinsic_score"],
        "is_pre_kev": bool(row["is_pre_kev"]),
        "is_pre_nvd": bool(row["is_pre_nvd"]),
        "is_pre_certfr": bool(row["is_pre_certfr"]),
        "is_pre_cve": bool(row["is_pre_cve"]),
        "in_kev": bool(row["in_kev"]),
        "in_certfr": bool(row["in_certfr"]),
        "nvd_status": row["nvd_status"],
        "cvss_score": row["cvss_score"],
        "epss_score": row["epss_score"],
        "epss_percentile": row["epss_percentile"],
        "epss_delta_7d": row["epss_delta_7d"],
        "epss_delta_30d": row["epss_delta_30d"],
        "epss_series": _json_loads(row["epss_series_json"], []),
        "ssvc": _json_loads(row["ssvc_json"], {}),
        "cwes": _json_loads(row["cwes_json"], []),
        "root_vendor": row["root_vendor"],
        "root_product": row["root_product"],
        "root_cpe": row["root_cpe"],
        "root_purl": row["root_purl"],
        "attribution_source": row["attribution_source"],
        "downstream_vendors": _json_loads(row["downstream_vendors_json"], []),
        "sources": _json_loads(row["sources_json"], []),
        "source_count": row["source_count"],
        "has_poc": bool(row["has_poc"]),
        "has_nuclei": bool(row["has_nuclei"]),
        "has_active_exploitation": bool(row["has_active_exploitation"]),
        "age_days": row["age_days"],
        "age_decay_applied": bool(row["age_decay_applied"]),
        "reactivated_legacy": bool(row["reactivated_legacy"]),
        "watchlist_match": bool(row["watchlist_match"]),
        "score_breakdown": _json_loads(row["score_breakdown_json"], {}),
        "first_published_at": row["first_published_at"],
        "first_seen_at": row["first_seen_at"],
        "last_seen_at": row["last_seen_at"],
        "updated_at": row["updated_at"],
    }


class Repository:
    """Accès structuré à la base SQLite VigiSignal."""

    def __init__(self, db: Database) -> None:
        self.db = db

    # ------------------------------------------------------------------
    # Sources config
    # ------------------------------------------------------------------
    def sync_sources_from_yaml(self, sources: list[dict[str, Any]]) -> None:
        """Insère les nouvelles sources du YAML sans écraser les overrides utilisateur."""
        now = utc_now_iso()
        with self.db.session() as conn:
            for src in sources:
                existing = conn.execute(
                    "SELECT source_id FROM sources_config WHERE source_id = ?",
                    (src["source_id"],),
                ).fetchone()
                if existing:
                    conn.execute(
                        """
                        UPDATE sources_config SET
                            name = ?,
                            category = ?,
                            parser = ?,
                            url = ?,
                            ttl_seconds = ?,
                            timeout_seconds = ?,
                            weight = ?,
                            config_json = ?,
                            updated_at = ?
                        WHERE source_id = ?
                        """,
                        (
                            src["name"],
                            src["category"],
                            src["parser"],
                            src["url"],
                            int(src.get("ttl_seconds", 900)),
                            int(src.get("timeout_seconds", 15)),
                            float(src.get("weight", 1.0)),
                            _json_dumps(src.get("config", {})),
                            now,
                            src["source_id"],
                        ),
                    )
                    continue
                conn.execute(
                    """
                    INSERT INTO sources_config(
                        source_id, name, category, parser, url, enabled,
                        ttl_seconds, timeout_seconds, weight, config_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        src["source_id"],
                        src["name"],
                        src["category"],
                        src["parser"],
                        src["url"],
                        1 if src.get("enabled", True) else 0,
                        int(src.get("ttl_seconds", 900)),
                        int(src.get("timeout_seconds", 15)),
                        float(src.get("weight", 1.0)),
                        _json_dumps(src.get("config", {})),
                        now,
                    ),
                )

    def list_sources(self, enabled_only: bool = False) -> list[dict[str, Any]]:
        query = "SELECT * FROM sources_config"
        params: list[Any] = []
        if enabled_only:
            query += " WHERE enabled = 1"
        query += " ORDER BY category, source_id"
        with self.db.session() as conn:
            rows = conn.execute(query, params).fetchall()
            return [
                {
                    "source_id": r["source_id"],
                    "name": r["name"],
                    "category": r["category"],
                    "parser": r["parser"],
                    "url": r["url"],
                    "enabled": bool(r["enabled"]),
                    "ttl_seconds": r["ttl_seconds"],
                    "timeout_seconds": r["timeout_seconds"],
                    "weight": r["weight"],
                    "config": _json_loads(r["config_json"], {}),
                    "updated_at": r["updated_at"],
                }
                for r in rows
            ]

    def get_source(self, source_id: str) -> dict[str, Any] | None:
        with self.db.session() as conn:
            r = conn.execute("SELECT * FROM sources_config WHERE source_id = ?", (source_id,)).fetchone()
            if not r:
                return None
            return {
                "source_id": r["source_id"],
                "name": r["name"],
                "category": r["category"],
                "parser": r["parser"],
                "url": r["url"],
                "enabled": bool(r["enabled"]),
                "ttl_seconds": r["ttl_seconds"],
                "timeout_seconds": r["timeout_seconds"],
                "weight": r["weight"],
                "config": _json_loads(r["config_json"], {}),
                "updated_at": r["updated_at"],
            }

    def upsert_source(self, src: dict[str, Any]) -> dict[str, Any]:
        now = utc_now_iso()
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT INTO sources_config(
                    source_id, name, category, parser, url, enabled,
                    ttl_seconds, timeout_seconds, weight, config_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(source_id) DO UPDATE SET
                    name = excluded.name,
                    category = excluded.category,
                    parser = excluded.parser,
                    url = excluded.url,
                    enabled = excluded.enabled,
                    ttl_seconds = excluded.ttl_seconds,
                    timeout_seconds = excluded.timeout_seconds,
                    weight = excluded.weight,
                    config_json = excluded.config_json,
                    updated_at = excluded.updated_at
                """,
                (
                    src["source_id"],
                    src["name"],
                    src["category"],
                    src["parser"],
                    src["url"],
                    1 if src.get("enabled", True) else 0,
                    int(src.get("ttl_seconds", 900)),
                    int(src.get("timeout_seconds", 15)),
                    float(src.get("weight", 1.0)),
                    _json_dumps(src.get("config", {})),
                    now,
                ),
            )
        return self.get_source(src["source_id"]) or src

    def update_source(self, source_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        current = self.get_source(source_id)
        if not current:
            return None
        for field in ("name", "category", "parser", "url", "enabled", "ttl_seconds", "timeout_seconds", "weight", "config"):
            if field in patch and patch[field] is not None:
                current[field] = patch[field]
        return self.upsert_source(current)

    # ------------------------------------------------------------------
    # HTTP Cache
    # ------------------------------------------------------------------
    def get_http_cache(self, cache_key: str) -> dict[str, Any] | None:
        with self.db.session() as conn:
            r = conn.execute("SELECT * FROM http_cache WHERE cache_key = ?", (cache_key,)).fetchone()
            if not r:
                return None
            return {
                "cache_key": r["cache_key"],
                "url": r["url"],
                "etag": r["etag"],
                "last_modified": r["last_modified"],
                "content_hash": r["content_hash"],
                "meta": _json_loads(r["meta_json"], {}),
                "payload_text": r["payload_text"],
                "fetched_at": r["fetched_at"],
                "expires_at": r["expires_at"],
            }

    def set_http_cache(
        self,
        cache_key: str,
        url: str,
        payload_text: str | None,
        ttl_seconds: int,
        etag: str | None = None,
        last_modified: str | None = None,
        content_hash: str | None = None,
        meta: dict[str, Any] | None = None,
    ) -> None:
        now = datetime.now(timezone.utc).replace(microsecond=0)
        expires = now + timedelta(seconds=max(0, ttl_seconds))
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT INTO http_cache(
                    cache_key, url, etag, last_modified, content_hash,
                    meta_json, payload_text, fetched_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    url = excluded.url,
                    etag = COALESCE(excluded.etag, http_cache.etag),
                    last_modified = COALESCE(excluded.last_modified, http_cache.last_modified),
                    content_hash = COALESCE(excluded.content_hash, http_cache.content_hash),
                    meta_json = excluded.meta_json,
                    payload_text = COALESCE(excluded.payload_text, http_cache.payload_text),
                    fetched_at = excluded.fetched_at,
                    expires_at = excluded.expires_at
                """,
                (
                    cache_key,
                    url,
                    etag,
                    last_modified,
                    content_hash,
                    _json_dumps(meta or {}),
                    payload_text,
                    now.isoformat(),
                    expires.isoformat(),
                ),
            )

    def touch_http_cache(self, cache_key: str, ttl_seconds: int) -> None:
        now = datetime.now(timezone.utc).replace(microsecond=0)
        expires = now + timedelta(seconds=max(0, ttl_seconds))
        with self.db.session() as conn:
            conn.execute(
                "UPDATE http_cache SET fetched_at = ?, expires_at = ? WHERE cache_key = ?",
                (now.isoformat(), expires.isoformat(), cache_key),
            )

    # ------------------------------------------------------------------
    # Circuit breakers
    # ------------------------------------------------------------------
    def get_circuit_breaker(self, source_id: str) -> dict[str, Any]:
        with self.db.session() as conn:
            r = conn.execute(
                "SELECT * FROM source_circuit_breakers WHERE source_id = ?", (source_id,)
            ).fetchone()
            if not r:
                return {
                    "source_id": source_id,
                    "consecutive_failures": 0,
                    "state": "closed",
                    "opened_at": None,
                    "cooldown_until": None,
                    "last_error": None,
                }
            return dict(r)

    def list_circuit_breakers(self) -> dict[str, dict[str, Any]]:
        with self.db.session() as conn:
            rows = conn.execute("SELECT * FROM source_circuit_breakers").fetchall()
            return {r["source_id"]: dict(r) for r in rows}

    def record_cb_success(self, source_id: str) -> None:
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT INTO source_circuit_breakers(
                    source_id, consecutive_failures, state, opened_at, cooldown_until, last_error
                ) VALUES (?, 0, 'closed', NULL, NULL, NULL)
                ON CONFLICT(source_id) DO UPDATE SET
                    consecutive_failures = 0,
                    state = 'closed',
                    opened_at = NULL,
                    cooldown_until = NULL,
                    last_error = NULL
                """,
                (source_id,),
            )

    def record_cb_failure(
        self, source_id: str, error: str, threshold: int = 3, cooldown_seconds: int = 900
    ) -> dict[str, Any]:
        cb = self.get_circuit_breaker(source_id)
        failures = int(cb["consecutive_failures"]) + 1
        now = datetime.now(timezone.utc).replace(microsecond=0)
        state = "open" if failures >= threshold else "closed"
        opened_at = now.isoformat() if state == "open" else cb.get("opened_at")
        cooldown_until = (
            (now + timedelta(seconds=cooldown_seconds)).isoformat() if state == "open" else None
        )
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT INTO source_circuit_breakers(
                    source_id, consecutive_failures, state, opened_at, cooldown_until, last_error
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(source_id) DO UPDATE SET
                    consecutive_failures = excluded.consecutive_failures,
                    state = excluded.state,
                    opened_at = excluded.opened_at,
                    cooldown_until = excluded.cooldown_until,
                    last_error = excluded.last_error
                """,
                (source_id, failures, state, opened_at, cooldown_until, error[:500]),
            )
        return self.get_circuit_breaker(source_id)

    def reset_circuit_breaker(self, source_id: str) -> None:
        self.record_cb_success(source_id)

    # ------------------------------------------------------------------
    # Source runs
    # ------------------------------------------------------------------
    def record_source_run(self, run: dict[str, Any]) -> None:
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT INTO source_runs(
                    run_id, source_id, status, http_status, cached_304,
                    items_fetched, duration_ms, error, started_at, finished_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run["run_id"],
                    run["source_id"],
                    run["status"],
                    run.get("http_status"),
                    1 if run.get("cached_304") else 0,
                    int(run.get("items_fetched", 0)),
                    int(run.get("duration_ms", 0)),
                    (run.get("error") or None),
                    run["started_at"],
                    run["finished_at"],
                ),
            )

    def get_latest_source_runs(self) -> dict[str, dict[str, Any]]:
        with self.db.session() as conn:
            rows = conn.execute(
                """
                SELECT sr.* FROM source_runs sr
                INNER JOIN (
                    SELECT source_id, MAX(id) AS max_id FROM source_runs GROUP BY source_id
                ) latest ON sr.id = latest.max_id
                """
            ).fetchall()
            return {r["source_id"]: dict(r) for r in rows}

    def get_runs_for_run_id(self, run_id: str) -> list[dict[str, Any]]:
        with self.db.session() as conn:
            rows = conn.execute(
                "SELECT * FROM source_runs WHERE run_id = ? ORDER BY source_id", (run_id,)
            ).fetchall()
            return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Raw items
    # ------------------------------------------------------------------
    def upsert_raw_items(self, items: list[dict[str, Any]]) -> int:
        if not items:
            return 0
        now = utc_now_iso()
        with self.db.session() as conn:
            for item in items:
                conn.execute(
                    """
                    INSERT INTO raw_items(
                        source_id, external_id, cve_ids_json, title, summary, url,
                        published_at, modified_at, vendor_hint, product_hint, cvss_score,
                        cwes_json, cpes_json, purls_json, tags_json, raw_json,
                        first_seen_at, last_seen_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(source_id, external_id) DO UPDATE SET
                        cve_ids_json = excluded.cve_ids_json,
                        title = excluded.title,
                        summary = excluded.summary,
                        url = excluded.url,
                        published_at = COALESCE(excluded.published_at, raw_items.published_at),
                        modified_at = COALESCE(excluded.modified_at, raw_items.modified_at),
                        vendor_hint = COALESCE(excluded.vendor_hint, raw_items.vendor_hint),
                        product_hint = COALESCE(excluded.product_hint, raw_items.product_hint),
                        cvss_score = COALESCE(excluded.cvss_score, raw_items.cvss_score),
                        cwes_json = excluded.cwes_json,
                        cpes_json = excluded.cpes_json,
                        purls_json = excluded.purls_json,
                        tags_json = excluded.tags_json,
                        raw_json = excluded.raw_json,
                        last_seen_at = excluded.last_seen_at
                    """,
                    (
                        item["source_id"],
                        str(item["external_id"])[:255],
                        _json_dumps(item.get("cve_ids", [])),
                        (item.get("title") or "")[:500],
                        (item.get("summary") or "")[:2000],
                        (item.get("url") or "")[:1000],
                        item.get("published_at"),
                        item.get("modified_at"),
                        item.get("vendor_hint"),
                        item.get("product_hint"),
                        item.get("cvss_score"),
                        _json_dumps(item.get("cwes", [])),
                        _json_dumps(item.get("cpes", [])),
                        _json_dumps(item.get("purls", [])),
                        _json_dumps(item.get("tags", [])),
                        _json_dumps(item.get("raw", {})),
                        now,
                        now,
                    ),
                )
        return len(items)

    def load_all_raw_items(self, max_age_days: int = 45) -> list[dict[str, Any]]:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=max_age_days)).isoformat()
        with self.db.session() as conn:
            rows = conn.execute(
                """
                SELECT * FROM raw_items
                WHERE last_seen_at >= ?
                ORDER BY last_seen_at DESC
                """,
                (cutoff,),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                out.append(
                    {
                        "source_id": r["source_id"],
                        "external_id": r["external_id"],
                        "cve_ids": _json_loads(r["cve_ids_json"], []),
                        "title": r["title"],
                        "summary": r["summary"],
                        "url": r["url"],
                        "published_at": r["published_at"],
                        "modified_at": r["modified_at"],
                        "vendor_hint": r["vendor_hint"],
                        "product_hint": r["product_hint"],
                        "cvss_score": r["cvss_score"],
                        "cwes": _json_loads(r["cwes_json"], []),
                        "cpes": _json_loads(r["cpes_json"], []),
                        "purls": _json_loads(r["purls_json"], []),
                        "tags": _json_loads(r["tags_json"], []),
                        "raw": _json_loads(r["raw_json"], {}),
                        "first_seen_at": r["first_seen_at"],
                        "last_seen_at": r["last_seen_at"],
                    }
                )
            return out

    # ------------------------------------------------------------------
    # Signals & components & downstream vendors
    # ------------------------------------------------------------------
    def upsert_signals(self, signals: list[dict[str, Any]]) -> None:
        now = utc_now_iso()
        with self.db.session() as conn:
            for s in signals:
                conn.execute(
                    """
                    INSERT INTO signals(
                        signal_key, cve_id, title, summary, score, level,
                        emergence_score, intrinsic_score,
                        is_pre_kev, is_pre_nvd, is_pre_certfr, is_pre_cve,
                        in_kev, in_certfr, nvd_status,
                        cvss_score, epss_score, epss_percentile, epss_delta_7d, epss_delta_30d,
                        epss_series_json, ssvc_json, cwes_json,
                        root_vendor, root_product, root_cpe, root_purl, attribution_source,
                        downstream_vendors_json, sources_json, source_count,
                        has_poc, has_nuclei, has_active_exploitation,
                        age_days, age_decay_applied, reactivated_legacy, watchlist_match,
                        score_breakdown_json, first_published_at, first_seen_at, last_seen_at, updated_at
                    ) VALUES (
                        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                    )
                    ON CONFLICT(signal_key) DO UPDATE SET
                        cve_id = excluded.cve_id,
                        title = excluded.title,
                        summary = excluded.summary,
                        score = excluded.score,
                        level = excluded.level,
                        emergence_score = excluded.emergence_score,
                        intrinsic_score = excluded.intrinsic_score,
                        is_pre_kev = excluded.is_pre_kev,
                        is_pre_nvd = excluded.is_pre_nvd,
                        is_pre_certfr = excluded.is_pre_certfr,
                        is_pre_cve = excluded.is_pre_cve,
                        in_kev = excluded.in_kev,
                        in_certfr = excluded.in_certfr,
                        nvd_status = excluded.nvd_status,
                        cvss_score = excluded.cvss_score,
                        epss_score = excluded.epss_score,
                        epss_percentile = excluded.epss_percentile,
                        epss_delta_7d = excluded.epss_delta_7d,
                        epss_delta_30d = excluded.epss_delta_30d,
                        epss_series_json = excluded.epss_series_json,
                        ssvc_json = excluded.ssvc_json,
                        cwes_json = excluded.cwes_json,
                        root_vendor = excluded.root_vendor,
                        root_product = excluded.root_product,
                        root_cpe = excluded.root_cpe,
                        root_purl = excluded.root_purl,
                        attribution_source = excluded.attribution_source,
                        downstream_vendors_json = excluded.downstream_vendors_json,
                        sources_json = excluded.sources_json,
                        source_count = excluded.source_count,
                        has_poc = excluded.has_poc,
                        has_nuclei = excluded.has_nuclei,
                        has_active_exploitation = excluded.has_active_exploitation,
                        age_days = excluded.age_days,
                        age_decay_applied = excluded.age_decay_applied,
                        reactivated_legacy = excluded.reactivated_legacy,
                        watchlist_match = excluded.watchlist_match,
                        score_breakdown_json = excluded.score_breakdown_json,
                        first_published_at = COALESCE(excluded.first_published_at, signals.first_published_at),
                        first_seen_at = MIN(signals.first_seen_at, excluded.first_seen_at),
                        last_seen_at = excluded.last_seen_at,
                        updated_at = excluded.updated_at
                    """,
                    (
                        s["signal_key"],
                        s.get("cve_id"),
                        s["title"][:500],
                        (s.get("summary") or "")[:2000],
                        int(s["score"]),
                        s["level"],
                        int(s.get("emergence_score", 0)),
                        int(s.get("intrinsic_score", 0)),
                        1 if s.get("is_pre_kev") else 0,
                        1 if s.get("is_pre_nvd") else 0,
                        1 if s.get("is_pre_certfr") else 0,
                        1 if s.get("is_pre_cve") else 0,
                        1 if s.get("in_kev") else 0,
                        1 if s.get("in_certfr") else 0,
                        s.get("nvd_status"),
                        s.get("cvss_score"),
                        s.get("epss_score"),
                        s.get("epss_percentile"),
                        s.get("epss_delta_7d"),
                        s.get("epss_delta_30d"),
                        _json_dumps(s.get("epss_series", [])),
                        _json_dumps(s.get("ssvc", {})),
                        _json_dumps(s.get("cwes", [])),
                        s.get("root_vendor"),
                        s.get("root_product"),
                        s.get("root_cpe"),
                        s.get("root_purl"),
                        s.get("attribution_source"),
                        _json_dumps(s.get("downstream_vendors", [])),
                        _json_dumps(s.get("sources", [])),
                        int(s.get("source_count", 0)),
                        1 if s.get("has_poc") else 0,
                        1 if s.get("has_nuclei") else 0,
                        1 if s.get("has_active_exploitation") else 0,
                        int(s.get("age_days", 0)),
                        1 if s.get("age_decay_applied") else 0,
                        1 if s.get("reactivated_legacy") else 0,
                        1 if s.get("watchlist_match") else 0,
                        _json_dumps(s.get("score_breakdown", {})),
                        s.get("first_published_at"),
                        s.get("first_seen_at") or now,
                        s.get("last_seen_at") or now,
                        now,
                    ),
                )
                # Components & downstream vendors
                conn.execute("DELETE FROM signal_components WHERE signal_key = ?", (s["signal_key"],))
                rv = s.get("root_vendor") or "Inconnu"
                rp = s.get("root_product") or "Non identifié"
                purl = s.get("root_purl") or ""
                eco = ""
                if purl.startswith("pkg:") and "/" in purl:
                    eco = purl[4:].split("/", 1)[0]
                conn.execute(
                    """
                    INSERT OR IGNORE INTO signal_components(signal_key, root_vendor, root_product, cpe, purl, ecosystem)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (s["signal_key"], rv, rp, s.get("root_cpe"), purl or None, eco or None),
                )
                conn.execute(
                    "DELETE FROM signal_downstream_vendors WHERE signal_key = ?", (s["signal_key"],)
                )
                for dv in s.get("downstream_entries", []):
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO signal_downstream_vendors(
                            signal_key, vendor, source_id, advisory_url, first_seen_at
                        ) VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            s["signal_key"],
                            dv["vendor"],
                            dv["source_id"],
                            dv.get("url") or "",
                            dv.get("first_seen_at") or now,
                        ),
                    )

    def get_signal(self, signal_key: str) -> dict[str, Any] | None:
        with self.db.session() as conn:
            row = conn.execute(
                "SELECT * FROM signals WHERE signal_key = ? OR cve_id = ?", (signal_key, signal_key)
            ).fetchone()
            if not row:
                return None
            sig = _row_to_signal(row)
            sig["timeline"] = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT source_id, source_category, published_at, first_seen_at
                    FROM source_sightings_timeline
                    WHERE signal_key = ?
                    ORDER BY COALESCE(published_at, first_seen_at) ASC
                    """,
                    (sig["signal_key"],),
                ).fetchall()
            ]
            sig["downstream_details"] = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT vendor, source_id, advisory_url, first_seen_at
                    FROM signal_downstream_vendors
                    WHERE signal_key = ?
                    ORDER BY vendor
                    """,
                    (sig["signal_key"],),
                ).fetchall()
            ]
            return sig

    def list_signals(
        self,
        *,
        level: str | None = None,
        min_score: int = 0,
        pre_kev: bool | None = None,
        pre_certfr: bool | None = None,
        pre_cve: bool | None = None,
        pre_nvd: bool | None = None,
        reactivated: bool | None = None,
        vendor: str | None = None,
        q: str | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        if q and q.strip():
            # Utilise FTS5 et applique les filtres
            found = self.search_signals_fts(q, limit=max(limit, 500))
            out: list[dict[str, Any]] = []
            for s in found:
                if level and s["level"].lower() != level.lower():
                    continue
                if s["score"] < min_score:
                    continue
                if pre_kev is True and not s["is_pre_kev"]:
                    continue
                if pre_certfr is True and not s["is_pre_certfr"]:
                    continue
                if pre_cve is True and not s["is_pre_cve"]:
                    continue
                if pre_nvd is True and not s["is_pre_nvd"]:
                    continue
                if reactivated is True and not s["reactivated_legacy"]:
                    continue
                if vendor:
                    vlow = vendor.lower()
                    if vlow not in (s.get("root_vendor") or "").lower() and vlow not in (
                        s.get("root_product") or ""
                    ).lower() and not any(vlow in dv.lower() for dv in s.get("downstream_vendors", [])):
                        continue
                out.append(s)
            return out[offset : offset + limit]

        clauses: list[str] = ["score >= ?"]
        params: list[Any] = [min_score]
        if level:
            clauses.append("LOWER(level) = LOWER(?)")
            params.append(level)
        if pre_kev is True:
            clauses.append("is_pre_kev = 1")
        if pre_certfr is True:
            clauses.append("is_pre_certfr = 1")
        if pre_cve is True:
            clauses.append("is_pre_cve = 1")
        if pre_nvd is True:
            clauses.append("is_pre_nvd = 1")
        if reactivated is True:
            clauses.append("reactivated_legacy = 1")
        if vendor:
            clauses.append(
                "(LOWER(COALESCE(root_vendor,'')) LIKE ? OR LOWER(COALESCE(root_product,'')) LIKE ? OR LOWER(downstream_vendors_json) LIKE ?)"
            )
            pat = f"%{vendor.lower()}%"
            params.extend([pat, pat, pat])
        where = " AND ".join(clauses)
        params.extend([limit, offset])
        with self.db.session() as conn:
            rows = conn.execute(
                f"SELECT * FROM signals WHERE {where} ORDER BY score DESC, last_seen_at DESC LIMIT ? OFFSET ?",
                params,
            ).fetchall()
            return [_row_to_signal(r) for r in rows]

    def search_signals_fts(self, raw_query: str, limit: int = 50) -> list[dict[str, Any]]:
        match_expr = sanitize_fts5_query(raw_query)
        if not match_expr:
            return []
        with self.db.session() as conn:
            rows = conn.execute(
                """
                SELECT s.*, bm25(signals_fts, 0.0, 10.0, 6.0, 2.0, 5.0, 5.0, 3.0, 3.0, 1.5) AS rank,
                       snippet(signals_fts, 2, '<mark>', '</mark>', '…', 18) AS snippet
                FROM signals_fts
                JOIN signals s ON s.signal_key = signals_fts.signal_key
                WHERE signals_fts MATCH ?
                ORDER BY rank ASC, s.score DESC
                LIMIT ?
                """,
                (match_expr, limit),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                sig = _row_to_signal(r)
                sig["search_rank"] = round(float(r["rank"]), 4)
                sig["search_snippet"] = r["snippet"]
                out.append(sig)
            return out

    def count_signals(self) -> int:
        with self.db.session() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM signals").fetchone()[0])

    # ------------------------------------------------------------------
    # Source sightings timeline (lead times)
    # ------------------------------------------------------------------
    def record_sightings(self, entries: list[dict[str, Any]]) -> None:
        if not entries:
            return
        with self.db.session() as conn:
            for e in entries:
                conn.execute(
                    """
                    INSERT INTO source_sightings_timeline(
                        signal_key, source_id, source_category, published_at, first_seen_at
                    ) VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(signal_key, source_id) DO UPDATE SET
                        published_at = CASE
                            WHEN source_sightings_timeline.published_at IS NULL THEN excluded.published_at
                            WHEN excluded.published_at IS NOT NULL AND excluded.published_at < source_sightings_timeline.published_at THEN excluded.published_at
                            ELSE source_sightings_timeline.published_at
                        END,
                        first_seen_at = CASE
                            WHEN excluded.first_seen_at < source_sightings_timeline.first_seen_at THEN excluded.first_seen_at
                            ELSE source_sightings_timeline.first_seen_at
                        END
                    """,
                    (
                        e["signal_key"],
                        e["source_id"],
                        e["source_category"],
                        e.get("published_at"),
                        e["first_seen_at"],
                    ),
                )

    def load_timeline_grouped(self) -> dict[str, list[dict[str, Any]]]:
        with self.db.session() as conn:
            rows = conn.execute("SELECT * FROM source_sightings_timeline").fetchall()
            grouped: dict[str, list[dict[str, Any]]] = {}
            for r in rows:
                grouped.setdefault(r["signal_key"], []).append(dict(r))
            return grouped

    # ------------------------------------------------------------------
    # Snapshots & Deltas
    # ------------------------------------------------------------------
    def record_snapshots(self, run_id: str, signals: list[dict[str, Any]], retention_days: int = 90) -> None:
        now = utc_now_iso()
        snap_date = now[:10]
        cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).strftime("%Y-%m-%d")
        with self.db.session() as conn:
            conn.executemany(
                """
                INSERT INTO signal_snapshots(
                    run_id, snapshot_date, signal_key, score, level,
                    epss_score, source_count, in_kev, in_certfr, root_product, captured_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        run_id,
                        snap_date,
                        s["signal_key"],
                        int(s["score"]),
                        s["level"],
                        s.get("epss_score"),
                        int(s.get("source_count", 0)),
                        1 if s.get("in_kev") else 0,
                        1 if s.get("in_certfr") else 0,
                        s.get("root_product"),
                        now,
                    )
                    for s in signals
                ],
            )
            conn.execute("DELETE FROM signal_snapshots WHERE snapshot_date < ?", (cutoff,))

    def get_latest_two_run_ids(self) -> list[str]:
        with self.db.session() as conn:
            rows = conn.execute(
                """
                SELECT run_id, MAX(id) AS max_id
                FROM signal_snapshots
                GROUP BY run_id
                ORDER BY max_id DESC
                LIMIT 2
                """
            ).fetchall()
            return [r["run_id"] for r in rows]

    def get_snapshots_for_run(self, run_id: str) -> dict[str, dict[str, Any]]:
        with self.db.session() as conn:
            rows = conn.execute(
                "SELECT * FROM signal_snapshots WHERE run_id = ?", (run_id,)
            ).fetchall()
            return {r["signal_key"]: dict(r) for r in rows}

    # ------------------------------------------------------------------
    # Clusters
    # ------------------------------------------------------------------
    def replace_clusters(self, clusters: list[dict[str, Any]]) -> None:
        now = utc_now_iso()
        with self.db.session() as conn:
            conn.execute("DELETE FROM vendor_clusters")
            conn.executemany(
                """
                INSERT INTO vendor_clusters(
                    cluster_key, cluster_type, name, signal_count_7d, signal_count_30d,
                    avg_score, max_score, imminent_count, velocity_ratio, top_signals_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        c["cluster_key"],
                        c["cluster_type"],
                        c["name"],
                        int(c["signal_count_7d"]),
                        int(c["signal_count_30d"]),
                        float(c["avg_score"]),
                        int(c["max_score"]),
                        int(c["imminent_count"]),
                        float(c["velocity_ratio"]),
                        _json_dumps(c.get("top_signals", [])),
                        now,
                    )
                    for c in clusters
                ],
            )

    def list_clusters(self, cluster_type: str | None = None, limit: int = 40) -> list[dict[str, Any]]:
        query = "SELECT * FROM vendor_clusters"
        params: list[Any] = []
        if cluster_type:
            query += " WHERE cluster_type = ?"
            params.append(cluster_type)
        query += " ORDER BY imminent_count DESC, signal_count_7d DESC, max_score DESC LIMIT ?"
        params.append(limit)
        with self.db.session() as conn:
            rows = conn.execute(query, params).fetchall()
            return [
                {
                    "cluster_key": r["cluster_key"],
                    "cluster_type": r["cluster_type"],
                    "name": r["name"],
                    "signal_count_7d": r["signal_count_7d"],
                    "signal_count_30d": r["signal_count_30d"],
                    "avg_score": round(r["avg_score"], 1),
                    "max_score": r["max_score"],
                    "imminent_count": r["imminent_count"],
                    "velocity_ratio": round(r["velocity_ratio"], 2),
                    "top_signals": _json_loads(r["top_signals_json"], []),
                    "updated_at": r["updated_at"],
                }
                for r in rows
            ]

    # ------------------------------------------------------------------
    # Watchlist
    # ------------------------------------------------------------------
    def list_watchlist(self) -> list[dict[str, Any]]:
        with self.db.session() as conn:
            rows = conn.execute("SELECT * FROM watchlist ORDER BY id DESC").fetchall()
            return [dict(r) for r in rows]

    def add_watchlist_item(self, kind: str, pattern: str, label: str = "") -> dict[str, Any]:
        now = utc_now_iso()
        clean_pattern = pattern.strip().lower()
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT INTO watchlist(kind, pattern, label, created_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(pattern) DO UPDATE SET
                    kind = excluded.kind,
                    label = excluded.label
                """,
                (kind, clean_pattern, label.strip() or clean_pattern, now),
            )
            r = conn.execute("SELECT * FROM watchlist WHERE pattern = ?", (clean_pattern,)).fetchone()
            return dict(r)

    def delete_watchlist_item(self, item_id: int) -> bool:
        with self.db.session() as conn:
            cur = conn.execute("DELETE FROM watchlist WHERE id = ?", (item_id,))
            return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Alert deliveries (deduplication)
    # ------------------------------------------------------------------
    def has_recent_alert(
        self,
        channel: str,
        target_hash: str,
        signal_key: str,
        alert_level: str,
        content_hash: str,
        cooldown_hours: int = 24,
    ) -> bool:
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=cooldown_hours)).isoformat()
        with self.db.session() as conn:
            r = conn.execute(
                """
                SELECT id FROM alert_deliveries
                WHERE channel = ? AND target_hash = ? AND signal_key = ?
                  AND alert_level = ? AND content_hash = ? AND sent_at >= ?
                  AND status IN ('sent', 'dry_run')
                LIMIT 1
                """,
                (channel, target_hash, signal_key, alert_level, content_hash, cutoff),
            ).fetchone()
            return r is not None

    def record_alert_delivery(
        self,
        channel: str,
        target_hash: str,
        signal_key: str,
        alert_level: str,
        content_hash: str,
        status: str,
        response_code: int | None = None,
    ) -> None:
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT INTO alert_deliveries(
                    channel, target_hash, signal_key, alert_level, content_hash,
                    status, response_code, sent_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    channel,
                    target_hash,
                    signal_key,
                    alert_level,
                    content_hash,
                    status,
                    response_code,
                    utc_now_iso(),
                ),
            )

    def list_alert_deliveries(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.db.session() as conn:
            rows = conn.execute(
                "SELECT * FROM alert_deliveries ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # App meta
    # ------------------------------------------------------------------
    def set_meta(self, key: str, value: str) -> None:
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT INTO app_meta(key, value, updated_at) VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                (key, value, utc_now_iso()),
            )

    def get_meta(self, key: str, default: str | None = None) -> str | None:
        with self.db.session() as conn:
            r = conn.execute("SELECT value FROM app_meta WHERE key = ?", (key,)).fetchone()
            return r["value"] if r else default
