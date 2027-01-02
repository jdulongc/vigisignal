"""Repository SQLite VigiSignal v3 :
- Catalogues complets `kev_catalog` et `certfr_catalog`
- Observations append-only versionnées (`observations` + `observation_cves` N:N)
- Historique EPSS local (`epss_history`)
- Signaux v3 (2 dimensions, 3 files) + FTS5 sécurisé contre les XSS
- Décisions de triage (`triage_decisions`), snapshots v3, manifests reproductibles
- Santé des sources (`source_health_runs`), cooldowns 429 (`domain_cooldowns`), résumés IA isolés.
"""

from __future__ import annotations

import hashlib
import html
import json
from datetime import date, datetime, timedelta, timezone
from typing import Any

from app.storage.database import Database, sanitize_fts5_query, utc_now_iso
from app.storage.repositories import Repository

_MARK_START = "[[VS_MARK_S_9F2A]]"
_MARK_END = "[[VS_MARK_E_9F2A]]"


def _json_dumps(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False)


def _json_loads(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except Exception:
        return default


def safe_fts_snippet(raw_snippet: str | None) -> str:
    """Échappe strictement le HTML externe issu de FTS5 puis ne réinsère que `<mark>` (anti-XSS 5.7)."""
    if not raw_snippet:
        return ""
    escaped = html.escape(raw_snippet)
    return escaped.replace(_MARK_START, "<mark>").replace(_MARK_END, "</mark>")


def _row_to_signal_v3(row: Any) -> dict[str, Any]:
    d = dict(row)
    return {
        "signal_key": d["signal_key"],
        "cve_id": d.get("cve_id"),
        "title": d["title"],
        "title_plain": d.get("title_plain") or d["title"],
        "summary": d.get("summary") or "",
        "lane": d["lane"],
        "priority_rank": int(d.get("priority_rank") or 0),
        "exploitation": {
            "level": d["exploitation_level"],
            "why": d.get("exploitation_why") or "",
            "evidence_ids": _json_loads(d.get("exploitation_evidence_json"), []),
        },
        "impact": {
            "level": d["impact_level"],
            "why": d.get("impact_why") or "",
        },
        "confidence": {
            "level": d["confidence_level"],
            "primary_sources": int(d.get("primary_sources_count") or 0),
            "contradictions": _json_loads(d.get("contradictions_json"), []),
        },
        "status_refs": {
            "kev": {"state": d.get("kev_state") or "unknown", "date": d.get("kev_date")},
            "certfr": {"state": d.get("certfr_state") or "unknown", "url": d.get("certfr_url")},
            "nvd": {"state": d.get("nvd_state") or "unknown"},
            "epss": {
                "value": d.get("epss_value"),
                "percentile": d.get("epss_percentile"),
                "delta_7d": d.get("epss_delta_7d"),
                "delta_30d": d.get("epss_delta_30d"),
                "as_of": d.get("epss_as_of"),
                "state": d.get("epss_state") or "not_fetched",
                "series": _json_loads(d.get("epss_series_json"), []),
            },
            "patch": {"state": d.get("patch_state") or "unknown", "version": d.get("patch_version")},
        },
        "product": {
            "vendor": d.get("root_vendor") or "Inconnu",
            "name": d.get("root_product") or "Non identifié",
            "cpe": d.get("root_cpe"),
            "purl": d.get("root_purl"),
            "attribution_source": d.get("attribution_source") or "unknown",
            "downstream_vendors": _json_loads(d.get("downstream_vendors_json"), []),
        },
        "cvss_score": d.get("cvss_score"),
        "cvss_vector": d.get("cvss_vector"),
        "cwes": _json_loads(d.get("cwes_json"), []),
        "sources": _json_loads(d.get("sources_json"), []),
        "source_count": int(d.get("source_count") or 0),
        "changes_since_last_run": _json_loads(d.get("changes_json"), []),
        "observation_window": {"from": d.get("observation_from"), "to": d.get("observation_to")},
        "suggested_action": d.get("suggested_action") or "watch",
        "watchlist_match": bool(d.get("watchlist_match")),
        "ai_summary": _json_loads(d.get("ai_summary_json"), None),
        "provenance": {
            "rules_version": d["rules_version"],
            "run_id": d["run_id"],
            "computed_at": d["computed_at"],
        },
        "first_published_at": d.get("first_published_at"),
        "first_seen_at": d["first_seen_at"],
        "last_seen_at": d["last_seen_at"],
        "is_active": bool(d.get("is_active", 1)),
    }


def _observation_content_hash(item: dict[str, Any]) -> str:
    payload = {
        "title": item.get("title") or "",
        "summary": item.get("summary") or "",
        "url": item.get("url") or "",
        "cvss_score": item.get("cvss_score"),
        "cves": sorted(set(item.get("cve_ids") or [])),
        "tags": sorted(set(item.get("tags") or [])),
        "flags": item.get("structured_flags") or {},
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()[:24]


def _compute_obs_diff(prev: dict[str, Any], cur: dict[str, Any]) -> str | None:
    diffs: list[str] = []
    prev_text = f"{prev.get('title') or ''} {prev.get('summary') or ''}".lower()
    cur_text = f"{cur.get('title') or ''} {cur.get('summary') or ''}".lower()
    for kw, label in (
        ("exploited in the wild", 'ajout de "exploited in the wild"'),
        ("actively exploited", 'ajout de "actively exploited"'),
        ("in the wild", 'ajout de "in the wild"'),
        ("exploitation active", 'ajout de "exploitation active"'),
        ("proof of concept", 'ajout de "proof of concept"'),
        ("patch", "mention de correctif ajoutée"),
        ("workaround", "mention de contournement ajoutée"),
    ):
        if kw not in prev_text and kw in cur_text:
            diffs.append(label)
    prev_flags = _json_loads(prev.get("structured_flags_json"), {})
    cur_flags = cur.get("structured_flags") or {}
    if not prev_flags.get("active_exploitation") and cur_flags.get("active_exploitation"):
        diffs.append("flag exploitation active activé")
    if prev.get("cvss_score") != cur.get("cvss_score") and cur.get("cvss_score") is not None:
        diffs.append(f"CVSS {prev.get('cvss_score') or 'n/a'} → {cur.get('cvss_score')}")
    prev_cves = set(prev.get("_cves") or [])
    cur_cves = set(cur.get("cve_ids") or [])
    new_cves = sorted(cur_cves - prev_cves)
    if new_cves:
        diffs.append(f"+{len(new_cves)} CVE ({', '.join(new_cves[:3])})")
    if not diffs and (prev.get("title") != cur.get("title") or (prev.get("summary") or "")[:300] != (cur.get("summary") or "")[:300]):
        diffs.append("contenu de l'avis mis à jour")
    return " ; ".join(diffs) if diffs else None


class V3Repository(Repository):
    """Étend `Repository` avec toutes les tables et requêtes VigiSignal v3."""

    def __init__(self, db: Database) -> None:
        super().__init__(db)

    # ------------------------------------------------------------------
    # Domain cooldowns (HTTP 429 Retry-After)
    # ------------------------------------------------------------------
    def get_domain_cooldown(self, host: str) -> dict[str, Any] | None:
        with self.db.session() as conn:
            r = conn.execute("SELECT * FROM domain_cooldowns WHERE host = ?", (host.lower(),)).fetchone()
            return dict(r) if r else None

    def set_domain_cooldown(self, host: str, cooldown_until: str, reason: str) -> None:
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT INTO domain_cooldowns(host, cooldown_until, reason, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(host) DO UPDATE SET
                    cooldown_until = excluded.cooldown_until,
                    reason = excluded.reason,
                    updated_at = excluded.updated_at
                """,
                (host.lower(), cooldown_until, reason[:240], utc_now_iso()),
            )

    def list_domain_cooldowns(self) -> list[dict[str, Any]]:
        with self.db.session() as conn:
            return [dict(r) for r in conn.execute("SELECT * FROM domain_cooldowns ORDER BY cooldown_until DESC").fetchall()]

    # ------------------------------------------------------------------
    # Catalogues de référence complets : CISA KEV & CERT-FR
    # ------------------------------------------------------------------
    def replace_kev_catalog(self, entries: list[dict[str, Any]], updated_at: str) -> int:
        if not entries:
            return 0
        with self.db.session() as conn:
            conn.executemany(
                """
                INSERT INTO kev_catalog(
                    cve_id, vendor_project, product, vulnerability_name,
                    date_added, due_date, known_ransomware, short_description, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cve_id) DO UPDATE SET
                    vendor_project = excluded.vendor_project,
                    product = excluded.product,
                    vulnerability_name = excluded.vulnerability_name,
                    date_added = excluded.date_added,
                    due_date = excluded.due_date,
                    known_ransomware = excluded.known_ransomware,
                    short_description = excluded.short_description,
                    updated_at = excluded.updated_at
                """,
                [
                    (
                        e["cve_id"],
                        e.get("vendor_project"),
                        e.get("product"),
                        e.get("vulnerability_name"),
                        e.get("date_added"),
                        e.get("due_date"),
                        int(e.get("known_ransomware", 0)),
                        e.get("short_description"),
                        updated_at,
                    )
                    for e in entries
                ],
            )
            return len(entries)

    def load_kev_catalog_map(self) -> dict[str, dict[str, Any]]:
        with self.db.session() as conn:
            rows = conn.execute("SELECT * FROM kev_catalog").fetchall()
            return {r["cve_id"]: dict(r) for r in rows}

    def count_kev_catalog(self) -> int:
        with self.db.session() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM kev_catalog").fetchone()[0])

    def upsert_certfr_catalog(self, entries: list[dict[str, Any]], seen_at: str) -> int:
        if not entries:
            return 0
        with self.db.session() as conn:
            conn.executemany(
                """
                INSERT INTO certfr_catalog(cve_id, ref_id, feed_type, title, url, published_at, first_seen_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cve_id, ref_id) DO UPDATE SET
                    feed_type = excluded.feed_type,
                    title = excluded.title,
                    url = excluded.url,
                    published_at = COALESCE(certfr_catalog.published_at, excluded.published_at)
                """,
                [
                    (
                        e["cve_id"],
                        e["ref_id"],
                        e.get("feed_type") or "advisory",
                        (e.get("title") or "")[:300],
                        e.get("url") or "",
                        e.get("published_at"),
                        seen_at,
                    )
                    for e in entries
                ],
            )
            return len(entries)

    def load_certfr_catalog_map(self) -> dict[str, dict[str, Any]]:
        with self.db.session() as conn:
            rows = conn.execute(
                "SELECT * FROM certfr_catalog ORDER BY CASE feed_type WHEN 'alert' THEN 0 ELSE 1 END, published_at DESC"
            ).fetchall()
            out: dict[str, dict[str, Any]] = {}
            for r in rows:
                out.setdefault(r["cve_id"], dict(r))
            return out

    # ------------------------------------------------------------------
    # Observations append-only & liaison N:N (sans plafond à 5 CVE)
    # ------------------------------------------------------------------
    def record_observations(self, run_id: str, items: list[dict[str, Any]], observed_at: str) -> dict[str, int]:
        """Ajoute uniquement les observations nouvelles ou modifiées (append-only par content_hash)."""
        inserted = 0
        updated_versions = 0
        unchanged = 0
        with self.db.session() as conn:
            for item in items:
                sid = str(item["source_id"])
                ext_id = str(item["external_id"])
                cves = sorted({str(c).upper() for c in (item.get("cve_ids") or []) if str(c).upper().startswith("CVE-")})
                scope = "single_cve" if len(cves) == 1 else ("bulletin" if len(cves) > 1 else "pre_cve")
                chash = _observation_content_hash({**item, "cve_ids": cves})

                prev_row = conn.execute(
                    """
                    SELECT * FROM observations
                    WHERE source_id = ? AND external_id = ?
                    ORDER BY version_num DESC, obs_id DESC LIMIT 1
                    """,
                    (sid, ext_id),
                ).fetchone()

                if prev_row and prev_row["content_hash"] == chash:
                    unchanged += 1
                    continue

                version_num = int(prev_row["version_num"]) + 1 if prev_row else 1
                diff_summary = None
                if prev_row:
                    prev_dict = dict(prev_row)
                    prev_dict["_cves"] = [
                        r["cve_id"]
                        for r in conn.execute(
                            "SELECT cve_id FROM observation_cves WHERE obs_id = ?", (prev_row["obs_id"],)
                        ).fetchall()
                    ]
                    diff_summary = _compute_obs_diff(prev_dict, {**item, "cve_ids": cves})
                    updated_versions += 1
                else:
                    inserted += 1

                cur = conn.execute(
                    """
                    INSERT INTO observations(
                        run_id, source_id, external_id, content_hash, version_num, scope,
                        title, summary, url, published_at, observed_at,
                        vendor_hint, product_hint, cvss_score, cvss_vector,
                        cwes_json, cpes_json, purls_json, tags_json,
                        structured_flags_json, diff_summary
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id,
                        sid,
                        ext_id,
                        chash,
                        version_num,
                        scope,
                        str(item.get("title") or "")[:500],
                        str(item.get("summary") or "")[:2000],
                        str(item.get("url") or ""),
                        item.get("published_at"),
                        observed_at,
                        item.get("vendor_hint"),
                        item.get("product_hint"),
                        item.get("cvss_score"),
                        item.get("cvss_vector"),
                        _json_dumps(item.get("cwes") or []),
                        _json_dumps(item.get("cpes") or []),
                        _json_dumps(item.get("purls") or []),
                        _json_dumps(item.get("tags") or []),
                        _json_dumps(item.get("structured_flags") or {}),
                        diff_summary,
                    ),
                )
                obs_id = int(cur.lastrowid)
                if cves:
                    conn.executemany(
                        "INSERT OR IGNORE INTO observation_cves(obs_id, cve_id) VALUES (?, ?)",
                        [(obs_id, c) for c in cves],
                    )
        return {"inserted": inserted, "updated_versions": updated_versions, "unchanged": unchanged}

    def load_latest_observations_window(self, max_age_days: int, ref_now: datetime) -> list[dict[str, Any]]:
        """Charge la dernière version de chaque observation active dans la fenêtre (ou modifiée récemment)."""
        cutoff = (ref_now - timedelta(days=max_age_days)).isoformat()
        with self.db.session() as conn:
            rows = conn.execute(
                """
                SELECT o.* FROM observations o
                INNER JOIN (
                    SELECT source_id, external_id, MAX(version_num) AS max_ver
                    FROM observations
                    GROUP BY source_id, external_id
                ) latest ON o.source_id = latest.source_id AND o.external_id = latest.external_id AND o.version_num = latest.max_ver
                WHERE (o.published_at IS NOT NULL AND o.published_at >= ?)
                   OR o.observed_at >= ?
                ORDER BY o.obs_id ASC
                """,
                (cutoff, cutoff),
            ).fetchall()
            if not rows:
                return []
            obs_ids = [int(r["obs_id"]) for r in rows]
            cves_by_obs: dict[int, list[str]] = {}
            for i in range(0, len(obs_ids), 500):
                chunk = obs_ids[i : i + 500]
                placeholders = ",".join("?" for _ in chunk)
                for cr in conn.execute(
                    f"SELECT obs_id, cve_id FROM observation_cves WHERE obs_id IN ({placeholders})", chunk
                ).fetchall():
                    cves_by_obs.setdefault(int(cr["obs_id"]), []).append(cr["cve_id"])
            out: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                out.append(
                    {
                        "obs_id": int(d["obs_id"]),
                        "run_id": d["run_id"],
                        "source_id": d["source_id"],
                        "external_id": d["external_id"],
                        "content_hash": d["content_hash"],
                        "version_num": int(d["version_num"]),
                        "scope": d["scope"],
                        "title": d["title"],
                        "summary": d["summary"],
                        "url": d["url"],
                        "published_at": d.get("published_at"),
                        "observed_at": d["observed_at"],
                        "vendor_hint": d.get("vendor_hint"),
                        "product_hint": d.get("product_hint"),
                        "cvss_score": d.get("cvss_score"),
                        "cvss_vector": d.get("cvss_vector"),
                        "cwes": _json_loads(d.get("cwes_json"), []),
                        "cpes": _json_loads(d.get("cpes_json"), []),
                        "purls": _json_loads(d.get("purls_json"), []),
                        "tags": _json_loads(d.get("tags_json"), []),
                        "structured_flags": _json_loads(d.get("structured_flags_json"), {}),
                        "diff_summary": d.get("diff_summary"),
                        "cve_ids": cves_by_obs.get(int(d["obs_id"]), []),
                    }
                )
            return out

    def load_observations_for_cves(self, cve_ids: list[str], limit_per_cve: int = 20) -> dict[str, list[dict[str, Any]]]:
        if not cve_ids:
            return {}
        out: dict[str, list[dict[str, Any]]] = {}
        with self.db.session() as conn:
            for i in range(0, len(cve_ids), 200):
                chunk = cve_ids[i : i + 200]
                ph = ",".join("?" for _ in chunk)
                rows = conn.execute(
                    f"""
                    SELECT oc.cve_id, o.*
                    FROM observation_cves oc
                    JOIN observations o ON o.obs_id = oc.obs_id
                    WHERE oc.cve_id IN ({ph})
                    ORDER BY o.observed_at DESC, o.version_num DESC
                    """,
                    chunk,
                ).fetchall()
                for r in rows:
                    cid = r["cve_id"]
                    bucket = out.setdefault(cid, [])
                    if len(bucket) >= limit_per_cve:
                        continue
                    bucket.append(
                        {
                            "obs_id": int(r["obs_id"]),
                            "source_id": r["source_id"],
                            "external_id": r["external_id"],
                            "version_num": int(r["version_num"]),
                            "scope": r["scope"],
                            "title": r["title"],
                            "summary": (r["summary"] or "")[:400],
                            "url": r["url"],
                            "published_at": r["published_at"],
                            "observed_at": r["observed_at"],
                            "cvss_score": r["cvss_score"],
                            "tags": _json_loads(r["tags_json"], []),
                            "structured_flags": _json_loads(r["structured_flags_json"], {}),
                            "diff_summary": r["diff_summary"],
                            "ai_diff": None,
                        }
                    )
        all_obs_ids = [o["obs_id"] for bucket in out.values() for o in bucket]
        if all_obs_ids:
            diff_map = self.load_observation_diff_ai_map(all_obs_ids)
            for bucket in out.values():
                for o in bucket:
                    o["ai_diff"] = diff_map.get(o["obs_id"])
        return out

    # ------------------------------------------------------------------
    # Historique EPSS local
    # ------------------------------------------------------------------
    def upsert_epss_history(self, rows: list[tuple[str, str, float, float, str | None]]) -> int:
        if not rows:
            return 0
        with self.db.session() as conn:
            conn.executemany(
                """
                INSERT INTO epss_history(cve_id, score_date, epss, percentile, model_version)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(cve_id, score_date) DO UPDATE SET
                    epss = excluded.epss,
                    percentile = excluded.percentile,
                    model_version = COALESCE(excluded.model_version, epss_history.model_version)
                """,
                rows,
            )
            return len(rows)

    def has_epss_date(self, score_date: str, min_rows: int = 20) -> bool:
        with self.db.session() as conn:
            cnt = int(
                conn.execute("SELECT COUNT(*) FROM epss_history WHERE score_date = ?", (score_date[:10],)).fetchone()[0]
            )
            return cnt >= min_rows

    def has_epss_date_near(self, target_date: str, tolerance_days: int = 2, min_rows: int = 20) -> bool:
        try:
            td = date.fromisoformat(target_date[:10])
        except ValueError:
            return False
        d_min = (td - timedelta(days=tolerance_days)).isoformat()
        d_max = (td + timedelta(days=tolerance_days)).isoformat()
        with self.db.session() as conn:
            cnt = int(
                conn.execute(
                    "SELECT COUNT(*) FROM epss_history WHERE score_date BETWEEN ? AND ?",
                    (d_min, d_max),
                ).fetchone()[0]
            )
            return cnt >= min_rows

    def get_latest_epss_date(self) -> str | None:
        with self.db.session() as conn:
            r = conn.execute("SELECT MAX(score_date) AS mx FROM epss_history").fetchone()
            return str(r["mx"]) if r and r["mx"] else None

    def load_epss_history_grouped(self, cve_ids: list[str]) -> dict[str, list[dict[str, Any]]]:
        if not cve_ids:
            return {}
        out: dict[str, list[dict[str, Any]]] = {}
        with self.db.session() as conn:
            for i in range(0, len(cve_ids), 400):
                chunk = cve_ids[i : i + 400]
                ph = ",".join("?" for _ in chunk)
                rows = conn.execute(
                    f"SELECT * FROM epss_history WHERE cve_id IN ({ph}) ORDER BY score_date ASC",
                    chunk,
                ).fetchall()
                for r in rows:
                    out.setdefault(r["cve_id"], []).append(dict(r))
        return out

    # ------------------------------------------------------------------
    # Signaux v3 & purge des zombies
    # ------------------------------------------------------------------
    def replace_active_signals_v3(self, signals: list[dict[str, Any]], run_id: str, computed_at: str) -> int:
        active_keys = {s["signal_key"] for s in signals}
        with self.db.session() as conn:
            for s in signals:
                expl = s["exploitation"]
                imp = s["impact"]
                conf = s["confidence"]
                refs = s["status_refs"]
                prod = s["product"]
                win = s["observation_window"]
                prov = s["provenance"]
                conn.execute(
                    """
                    INSERT INTO signals_v3(
                        signal_key, cve_id, title, title_plain, summary,
                        lane, priority_rank,
                        exploitation_level, exploitation_why, exploitation_evidence_json,
                        impact_level, impact_why,
                        confidence_level, primary_sources_count, contradictions_json,
                        kev_state, kev_date, certfr_state, certfr_url, nvd_state,
                        epss_value, epss_percentile, epss_delta_7d, epss_delta_30d, epss_as_of, epss_state, epss_series_json,
                        cvss_score, cvss_vector, patch_state, patch_version,
                        root_vendor, root_product, root_cpe, root_purl, attribution_source, downstream_vendors_json,
                        cwes_json, sources_json, source_count, changes_json,
                        observation_from, observation_to, suggested_action, watchlist_match, ai_summary_json,
                        rules_version, run_id, computed_at,
                        first_published_at, first_seen_at, last_seen_at, is_active
                    ) VALUES (
                        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1
                    )
                    ON CONFLICT(signal_key) DO UPDATE SET
                        cve_id = excluded.cve_id,
                        title = excluded.title,
                        title_plain = excluded.title_plain,
                        summary = excluded.summary,
                        lane = excluded.lane,
                        priority_rank = excluded.priority_rank,
                        exploitation_level = excluded.exploitation_level,
                        exploitation_why = excluded.exploitation_why,
                        exploitation_evidence_json = excluded.exploitation_evidence_json,
                        impact_level = excluded.impact_level,
                        impact_why = excluded.impact_why,
                        confidence_level = excluded.confidence_level,
                        primary_sources_count = excluded.primary_sources_count,
                        contradictions_json = excluded.contradictions_json,
                        kev_state = excluded.kev_state,
                        kev_date = excluded.kev_date,
                        certfr_state = excluded.certfr_state,
                        certfr_url = excluded.certfr_url,
                        nvd_state = excluded.nvd_state,
                        epss_value = excluded.epss_value,
                        epss_percentile = excluded.epss_percentile,
                        epss_delta_7d = excluded.epss_delta_7d,
                        epss_delta_30d = excluded.epss_delta_30d,
                        epss_as_of = excluded.epss_as_of,
                        epss_state = excluded.epss_state,
                        epss_series_json = excluded.epss_series_json,
                        cvss_score = excluded.cvss_score,
                        cvss_vector = excluded.cvss_vector,
                        patch_state = excluded.patch_state,
                        patch_version = excluded.patch_version,
                        root_vendor = excluded.root_vendor,
                        root_product = excluded.root_product,
                        root_cpe = excluded.root_cpe,
                        root_purl = excluded.root_purl,
                        attribution_source = excluded.attribution_source,
                        downstream_vendors_json = excluded.downstream_vendors_json,
                        cwes_json = excluded.cwes_json,
                        sources_json = excluded.sources_json,
                        source_count = excluded.source_count,
                        changes_json = excluded.changes_json,
                        observation_from = excluded.observation_from,
                        observation_to = excluded.observation_to,
                        suggested_action = excluded.suggested_action,
                        watchlist_match = excluded.watchlist_match,
                        ai_summary_json = COALESCE(excluded.ai_summary_json, signals_v3.ai_summary_json),
                        rules_version = excluded.rules_version,
                        run_id = excluded.run_id,
                        computed_at = excluded.computed_at,
                        first_published_at = COALESCE(excluded.first_published_at, signals_v3.first_published_at),
                        first_seen_at = MIN(signals_v3.first_seen_at, excluded.first_seen_at),
                        last_seen_at = excluded.last_seen_at,
                        is_active = 1
                    """,
                    (
                        s["signal_key"],
                        s.get("cve_id"),
                        s["title"][:500],
                        (s.get("title_plain") or s["title"])[:500],
                        (s.get("summary") or "")[:2000],
                        s["lane"],
                        int(s.get("priority_rank") or 0),
                        expl["level"],
                        expl.get("why") or "",
                        _json_dumps(expl.get("evidence_ids") or []),
                        imp["level"],
                        imp.get("why") or "",
                        conf["level"],
                        int(conf.get("primary_sources") or 0),
                        _json_dumps(conf.get("contradictions") or []),
                        refs["kev"]["state"],
                        refs["kev"].get("date"),
                        refs["certfr"]["state"],
                        refs["certfr"].get("url"),
                        refs["nvd"]["state"],
                        refs["epss"].get("value"),
                        refs["epss"].get("percentile"),
                        refs["epss"].get("delta_7d"),
                        refs["epss"].get("delta_30d"),
                        refs["epss"].get("as_of"),
                        refs["epss"].get("state") or "not_fetched",
                        _json_dumps(refs["epss"].get("series") or []),
                        s.get("cvss_score"),
                        s.get("cvss_vector"),
                        refs["patch"]["state"],
                        refs["patch"].get("version"),
                        prod.get("vendor"),
                        prod.get("name"),
                        prod.get("cpe"),
                        prod.get("purl"),
                        prod.get("attribution_source"),
                        _json_dumps(prod.get("downstream_vendors") or []),
                        _json_dumps(s.get("cwes") or []),
                        _json_dumps(s.get("sources") or []),
                        int(s.get("source_count") or 0),
                        _json_dumps(s.get("changes_since_last_run") or []),
                        win.get("from"),
                        win.get("to"),
                        s.get("suggested_action") or "watch",
                        1 if s.get("watchlist_match") else 0,
                        _json_dumps(s["ai_summary"]) if s.get("ai_summary") else None,
                        prov["rules_version"],
                        run_id,
                        computed_at,
                        s.get("first_published_at"),
                        s.get("first_seen_at") or computed_at,
                        s.get("last_seen_at") or computed_at,
                    ),
                )
            # Fin des zombies : tout signal non recalculé sur ce run passe is_active = 0.
            existing = [r["signal_key"] for r in conn.execute("SELECT signal_key FROM signals_v3 WHERE is_active = 1").fetchall()]
            stale_keys = [k for k in existing if k not in active_keys]
            for i in range(0, len(stale_keys), 400):
                chunk = stale_keys[i : i + 400]
                ph = ",".join("?" for _ in chunk)
                conn.execute(f"UPDATE signals_v3 SET is_active = 0 WHERE signal_key IN ({ph})", chunk)
        return len(signals)

    def get_signal_v3(self, signal_key: str) -> dict[str, Any] | None:
        with self.db.session() as conn:
            r = conn.execute("SELECT * FROM signals_v3 WHERE signal_key = ?", (signal_key,)).fetchone()
            if not r:
                return None
            sig = _row_to_signal_v3(r)
            cve = sig.get("cve_id") or (signal_key if signal_key.startswith("CVE-") else None)
            if cve:
                sig["observations"] = self.load_observations_for_cves([cve], limit_per_cve=40).get(cve, [])
            else:
                rows = conn.execute(
                    "SELECT * FROM observations WHERE external_id = ? ORDER BY observed_at DESC, version_num DESC LIMIT 20",
                    (signal_key,),
                ).fetchall()
                sig["observations"] = [
                    {
                        "obs_id": int(o["obs_id"]),
                        "source_id": o["source_id"],
                        "external_id": o["external_id"],
                        "version_num": int(o["version_num"]),
                        "scope": o["scope"],
                        "title": o["title"],
                        "summary": (o["summary"] or "")[:400],
                        "url": o["url"],
                        "published_at": o["published_at"],
                        "observed_at": o["observed_at"],
                        "cvss_score": o["cvss_score"],
                        "tags": _json_loads(o["tags_json"], []),
                        "structured_flags": _json_loads(o["structured_flags_json"], {}),
                        "diff_summary": o["diff_summary"],
                        "ai_diff": None,
                    }
                    for o in rows
                ]
                pre_ids = [o["obs_id"] for o in sig["observations"]]
                if pre_ids:
                    dmap = self.load_observation_diff_ai_map(pre_ids)
                    for o in sig["observations"]:
                        o["ai_diff"] = dmap.get(o["obs_id"])
            sig["ai_diffs"] = self.load_signal_ai_diffs_map([signal_key]).get(signal_key, [])
            sig["ai_extraction"] = self.load_ai_extractions_map([signal_key]).get(signal_key)
            sig["ai_contradiction"] = self.load_ai_contradictions_map([signal_key]).get(signal_key)
            sig["ai_playbook"] = self.load_ai_playbooks_map([signal_key]).get(signal_key)
            triage = conn.execute("SELECT * FROM triage_decisions WHERE signal_key = ?", (signal_key,)).fetchone()
            sig["triage"] = (
                {
                    "state": triage["state"],
                    "snooze_conditions": _json_loads(triage["snooze_conditions_json"], []),
                    "snoozed_state": _json_loads(triage["snoozed_state_json"], {}),
                    "note": triage["note"],
                    "updated_at": triage["updated_at"],
                }
                if triage
                else {"state": "new", "snooze_conditions": [], "snoozed_state": {}, "note": "", "updated_at": None}
            )
            return sig

    def list_signals_v3(
        self,
        *,
        lane: str | None = None,
        q: str | None = None,
        product: str | None = None,
        exploitation: str | None = None,
        source: str | None = None,
        changed_only: bool = False,
        include_inactive: bool = False,
        sort_by: str = "changed",
        limit: int = 200,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        if q and q.strip():
            raw = self.search_signals_v3_fts(q, limit=max(limit + offset, 400), include_inactive=include_inactive)
        else:
            clauses: list[str] = []
            params: list[Any] = []
            if not include_inactive:
                clauses.append("is_active = 1")
            if lane:
                clauses.append("lane = ?")
                params.append(lane)
            if exploitation:
                clauses.append("exploitation_level = ?")
                params.append(exploitation)
            if product:
                clauses.append("(LOWER(COALESCE(root_product,'')) LIKE ? OR LOWER(COALESCE(root_vendor,'')) LIKE ?)")
                pat = f"%{product.lower()}%"
                params.extend([pat, pat])
            if source:
                clauses.append("LOWER(sources_json) LIKE ?")
                params.append(f'%"{source.lower()}"%')
            where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
            with self.db.session() as conn:
                rows = conn.execute(
                    f"SELECT * FROM signals_v3 {where} ORDER BY priority_rank DESC, last_seen_at DESC LIMIT 2000",
                    params,
                ).fetchall()
            raw = [_row_to_signal_v3(r) for r in rows]

        # Filtrage additionnel post-FTS5 / tri
        out: list[dict[str, Any]] = []
        for s in raw:
            if lane and s["lane"] != lane:
                continue
            if exploitation and s["exploitation"]["level"] != exploitation:
                continue
            if product:
                pl = product.lower()
                if pl not in (s["product"]["name"] or "").lower() and pl not in (s["product"]["vendor"] or "").lower():
                    continue
            if source and source.lower() not in [x.lower() for x in (s.get("sources") or [])]:
                continue
            if changed_only and not s.get("changes_since_last_run"):
                continue
            out.append(s)

        # Joindre les décisions de triage
        triage_map = self.load_triage_map()
        for s in out:
            s["triage"] = triage_map.get(
                s["signal_key"],
                {"state": "new", "snooze_conditions": [], "snoozed_state": {}, "note": "", "updated_at": None},
            )

        if sort_by == "changed":
            out.sort(
                key=lambda s: (
                    1 if s.get("changes_since_last_run") else 0,
                    int(s.get("priority_rank") or 0),
                    str(s.get("last_seen_at") or ""),
                ),
                reverse=True,
            )
        elif sort_by == "epss":
            out.sort(
                key=lambda s: (float(s["status_refs"]["epss"]["value"] or 0.0), int(s.get("priority_rank") or 0)),
                reverse=True,
            )
        elif sort_by == "delta7":
            out.sort(
                key=lambda s: (float(s["status_refs"]["epss"]["delta_7d"] or -1.0), int(s.get("priority_rank") or 0)),
                reverse=True,
            )
        else:
            out.sort(
                key=lambda s: (int(s.get("priority_rank") or 0), str(s.get("last_seen_at") or "")),
                reverse=True,
            )
        page = out[offset : offset + limit]
        if page:
            keys = [s["signal_key"] for s in page]
            diffs_map = self.load_signal_ai_diffs_map(keys)
            ext_map = self.load_ai_extractions_map(keys)
            contra_map = self.load_ai_contradictions_map(keys)
            play_map = self.load_ai_playbooks_map(keys)
            for s in page:
                sk = s["signal_key"]
                s["ai_diffs"] = diffs_map.get(sk, [])
                s["ai_extraction"] = ext_map.get(sk)
                s["ai_contradiction"] = contra_map.get(sk)
                s["ai_playbook"] = play_map.get(sk)
        return page

    def search_signals_v3_fts(
        self, raw_query: str, limit: int = 100, *, include_inactive: bool = False
    ) -> list[dict[str, Any]]:
        match_expr = sanitize_fts5_query(raw_query)
        if not match_expr:
            return []
        active_clause = "" if include_inactive else "AND s.is_active = 1"
        with self.db.session() as conn:
            rows = conn.execute(
                f"""
                SELECT s.*, bm25(signals_v3_fts, 0.0, 10.0, 6.0, 6.0, 2.0, 5.0, 5.0, 3.0, 3.0, 1.5) AS rank,
                       snippet(signals_v3_fts, 2, ?, ?, '…', 18) AS raw_snippet
                FROM signals_v3_fts
                JOIN signals_v3 s ON s.signal_key = signals_v3_fts.signal_key
                WHERE signals_v3_fts MATCH ? {active_clause}
                ORDER BY rank ASC, s.priority_rank DESC
                LIMIT ?
                """,
                (_MARK_START, _MARK_END, match_expr, limit),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                sig = _row_to_signal_v3(r)
                sig["search_rank"] = round(float(r["rank"]), 4)
                sig["search_snippet"] = safe_fts_snippet(r["raw_snippet"])
                out.append(sig)
            return out

    # ------------------------------------------------------------------
    # Décisions de triage (vérité terrain)
    # ------------------------------------------------------------------
    def load_triage_map(self) -> dict[str, dict[str, Any]]:
        with self.db.session() as conn:
            rows = conn.execute("SELECT * FROM triage_decisions").fetchall()
            return {
                r["signal_key"]: {
                    "state": r["state"],
                    "snooze_conditions": _json_loads(r["snooze_conditions_json"], []),
                    "snoozed_state": _json_loads(r["snoozed_state_json"], {}),
                    "note": r["note"],
                    "updated_at": r["updated_at"],
                }
                for r in rows
            }

    def upsert_triage(
        self,
        signal_key: str,
        state: str,
        snooze_conditions: list[str] | None = None,
        snoozed_state: dict[str, Any] | None = None,
        note: str = "",
    ) -> dict[str, Any]:
        now = utc_now_iso()
        conds = snooze_conditions or []
        snap = snoozed_state or {}
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT INTO triage_decisions(signal_key, state, snooze_conditions_json, snoozed_state_json, note, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(signal_key) DO UPDATE SET
                    state = excluded.state,
                    snooze_conditions_json = excluded.snooze_conditions_json,
                    snoozed_state_json = excluded.snoozed_state_json,
                    note = excluded.note,
                    updated_at = excluded.updated_at
                """,
                (signal_key, state, _json_dumps(conds), _json_dumps(snap), note[:500], now),
            )
        return {
            "signal_key": signal_key,
            "state": state,
            "snooze_conditions": conds,
            "snoozed_state": snap,
            "note": note[:500],
            "updated_at": now,
        }

    # ------------------------------------------------------------------
    # Snapshots v3 & manifests reproductibles
    # ------------------------------------------------------------------
    def get_previous_snapshot_map_v3(self, current_run_id: str) -> tuple[str | None, dict[str, dict[str, Any]]]:
        with self.db.session() as conn:
            r = conn.execute(
                """
                SELECT run_id FROM signal_snapshots_v3
                WHERE run_id != ?
                ORDER BY id DESC LIMIT 1
                """,
                (current_run_id,),
            ).fetchone()
            if not r:
                return None, {}
            prev_run = str(r["run_id"])
            rows = conn.execute(
                "SELECT * FROM signal_snapshots_v3 WHERE run_id = ?", (prev_run,)
            ).fetchall()
            return prev_run, {row["signal_key"]: dict(row) for row in rows}

    def record_snapshots_v3(
        self,
        run_id: str,
        signals: list[dict[str, Any]],
        rules_version: str,
        captured_at: str,
        retention_days: int = 120,
    ) -> None:
        snap_date = captured_at[:10]
        cutoff = (datetime.fromisoformat(captured_at.replace("Z", "+00:00")) - timedelta(days=retention_days)).strftime("%Y-%m-%d")
        with self.db.session() as conn:
            conn.executemany(
                """
                INSERT INTO signal_snapshots_v3(
                    run_id, snapshot_date, signal_key, lane, priority_rank,
                    exploitation_level, impact_level, kev_state, epss_value,
                    has_verified_poc, primary_sources_count, rules_version, captured_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        run_id,
                        snap_date,
                        s["signal_key"],
                        s["lane"],
                        int(s.get("priority_rank") or 0),
                        s["exploitation"]["level"],
                        s["impact"]["level"],
                        s["status_refs"]["kev"]["state"],
                        s["status_refs"]["epss"].get("value"),
                        1 if s.get("_has_verified_poc") else 0,
                        int(s["confidence"]["primary_sources"] or 0),
                        rules_version,
                        captured_at,
                    )
                    for s in signals
                ],
            )
            conn.execute("DELETE FROM signal_snapshots_v3 WHERE snapshot_date < ?", (cutoff,))

    def record_run_manifest(
        self,
        run_id: str,
        run_clock: str,
        rules_version: str,
        rules_hash: str,
        sources_manifest: dict[str, Any],
        summary: dict[str, Any],
    ) -> None:
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO run_manifests(
                    run_id, run_clock, rules_version, rules_hash,
                    sources_manifest_json, summary_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    run_clock,
                    rules_version,
                    rules_hash,
                    _json_dumps(sources_manifest),
                    _json_dumps(summary),
                    run_clock,
                ),
            )

    def get_run_manifest(self, run_id: str) -> dict[str, Any] | None:
        with self.db.session() as conn:
            r = conn.execute("SELECT * FROM run_manifests WHERE run_id = ?", (run_id,)).fetchone()
            if not r:
                return None
            return {
                "run_id": r["run_id"],
                "run_clock": r["run_clock"],
                "rules_version": r["rules_version"],
                "rules_hash": r["rules_hash"],
                "sources_manifest": _json_loads(r["sources_manifest_json"], {}),
                "summary": _json_loads(r["summary_json"], {}),
                "created_at": r["created_at"],
            }

    def list_run_manifests(self, limit: int = 10) -> list[dict[str, Any]]:
        with self.db.session() as conn:
            rows = conn.execute("SELECT * FROM run_manifests ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
            return [
                {
                    "run_id": r["run_id"],
                    "run_clock": r["run_clock"],
                    "rules_version": r["rules_version"],
                    "rules_hash": r["rules_hash"],
                    "summary": _json_loads(r["summary_json"], {}),
                    "created_at": r["created_at"],
                }
                for r in rows
            ]

    # ------------------------------------------------------------------
    # Santé des sources (avec moyenne 7j & erreurs de parsing)
    # ------------------------------------------------------------------
    def get_source_avg_items_7d(self, source_id: str, ref_now: datetime) -> float | None:
        cutoff = (ref_now - timedelta(days=7)).isoformat()
        with self.db.session() as conn:
            r = conn.execute(
                """
                SELECT AVG(items_fetched) AS avg_items, COUNT(*) AS n
                FROM source_health_runs
                WHERE source_id = ? AND finished_at >= ? AND status IN ('ok', 'degraded')
                """,
                (source_id, cutoff),
            ).fetchone()
            if not r or int(r["n"] or 0) < 2 or r["avg_items"] is None:
                return None
            return round(float(r["avg_items"]), 2)

    def record_source_health(self, run_id: str, rows: list[dict[str, Any]]) -> None:
        if not rows:
            return
        with self.db.session() as conn:
            conn.executemany(
                """
                INSERT OR REPLACE INTO source_health_runs(
                    run_id, source_id, status, http_status, cached_304, rate_limited,
                    items_fetched, parse_errors, avg_items_7d, payload_hash,
                    duration_ms, error, started_at, finished_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        run_id,
                        r["source_id"],
                        r["status"],
                        r.get("http_status"),
                        1 if r.get("cached_304") else 0,
                        1 if r.get("rate_limited") else 0,
                        int(r.get("items_fetched") or 0),
                        int(r.get("parse_errors") or 0),
                        r.get("avg_items_7d"),
                        r.get("payload_hash"),
                        int(r.get("duration_ms") or 0),
                        (r.get("error") or None),
                        r["started_at"],
                        r["finished_at"],
                    )
                    for r in rows
                ],
            )

    def get_latest_source_health(self) -> dict[str, dict[str, Any]]:
        with self.db.session() as conn:
            rows = conn.execute(
                """
                SELECT h.* FROM source_health_runs h
                INNER JOIN (
                    SELECT source_id, MAX(finished_at) AS max_fin
                    FROM source_health_runs GROUP BY source_id
                ) latest ON h.source_id = latest.source_id AND h.finished_at = latest.max_fin
                """
            ).fetchall()
            return {r["source_id"]: dict(r) for r in rows}

    def get_last_success_map(self) -> dict[str, str]:
        with self.db.session() as conn:
            rows = conn.execute(
                """
                SELECT source_id, MAX(finished_at) AS last_ok
                FROM source_health_runs
                WHERE status IN ('ok', 'degraded')
                GROUP BY source_id
                """
            ).fetchall()
            return {r["source_id"]: str(r["last_ok"]) for r in rows if r["last_ok"]}

    # ------------------------------------------------------------------
    # Résumés IA isolés (cache par input_hash)
    # ------------------------------------------------------------------
    def get_ai_summary(self, signal_key: str, input_hash: str) -> dict[str, Any] | None:
        with self.db.session() as conn:
            r = conn.execute(
                "SELECT * FROM signal_ai_summaries WHERE signal_key = ? AND input_hash = ?",
                (signal_key, input_hash),
            ).fetchone()
            return dict(r) if r else None

    def upsert_ai_summary(self, row: dict[str, Any]) -> None:
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO signal_ai_summaries(
                    signal_key, input_hash, provider, model,
                    title_plain_fr, summary_fr, why_now_fr,
                    exposure_check_fr, mitigation_fr, generated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    row["signal_key"],
                    row["input_hash"],
                    row["provider"],
                    row["model"],
                    row["title_plain_fr"],
                    row["summary_fr"],
                    row["why_now_fr"],
                    row.get("exposure_check_fr") or "",
                    row.get("mitigation_fr") or "",
                    row["generated_at"],
                ),
            )

    # ------------------------------------------------------------------
    # Track 2 : Qualification IA des diffs silencieux d'avis éditeur
    # ------------------------------------------------------------------
    def load_unqualified_modified_observations(self, limit: int = 20) -> list[dict[str, Any]]:
        with self.db.session() as conn:
            rows = conn.execute(
                """
                SELECT cur.obs_id, cur.source_id, cur.external_id, cur.version_num,
                       cur.title, cur.summary, cur.diff_summary, cur.observed_at,
                       prev.obs_id AS prev_obs_id, prev.title AS prev_title, prev.summary AS prev_summary
                FROM observations cur
                LEFT JOIN observations prev
                  ON prev.source_id = cur.source_id
                 AND prev.external_id = cur.external_id
                 AND prev.version_num = cur.version_num - 1
                LEFT JOIN observation_diff_ai ai
                  ON ai.obs_id = cur.obs_id
                WHERE cur.version_num > 1
                  AND ai.obs_id IS NULL
                ORDER BY cur.observed_at DESC, cur.obs_id DESC
                LIMIT ?
                """,
                (max(1, int(limit)),),
            ).fetchall()
            if not rows:
                return []
            obs_ids = [int(r["obs_id"]) for r in rows]
            ph = ",".join("?" for _ in obs_ids)
            cves_map: dict[int, list[str]] = {}
            for cr in conn.execute(
                f"SELECT obs_id, cve_id FROM observation_cves WHERE obs_id IN ({ph})",
                obs_ids,
            ).fetchall():
                cves_map.setdefault(int(cr["obs_id"]), []).append(str(cr["cve_id"]))
            return [
                {
                    "obs_id": int(r["obs_id"]),
                    "prev_obs_id": int(r["prev_obs_id"]) if r["prev_obs_id"] is not None else None,
                    "source_id": str(r["source_id"]),
                    "external_id": str(r["external_id"]),
                    "version_num": int(r["version_num"]),
                    "prev_title": str(r["prev_title"] or ""),
                    "prev_summary": str(r["prev_summary"] or ""),
                    "title": str(r["title"] or ""),
                    "summary": str(r["summary"] or ""),
                    "diff_summary": str(r["diff_summary"] or ""),
                    "observed_at": str(r["observed_at"] or ""),
                    "cve_ids": cves_map.get(int(r["obs_id"]), []),
                }
                for r in rows
            ]

    def upsert_observation_diff_ai(self, row: dict[str, Any]) -> None:
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO observation_diff_ai(
                    obs_id, prev_obs_id, source_id, external_id,
                    category, label_fr, reason_fr, evidence_quote,
                    provider, model, generated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    int(row["obs_id"]),
                    int(row["prev_obs_id"]) if row.get("prev_obs_id") is not None else None,
                    row["source_id"],
                    row["external_id"],
                    row["category"],
                    row["label_fr"],
                    row["reason_fr"],
                    row.get("evidence_quote") or "",
                    row["provider"],
                    row["model"],
                    row["generated_at"],
                ),
            )

    @staticmethod
    def _row_to_diff_ai(r: Any) -> dict[str, Any]:
        return {
            "obs_id": int(r["obs_id"]),
            "prev_obs_id": int(r["prev_obs_id"]) if r["prev_obs_id"] is not None else None,
            "source_id": r["source_id"],
            "external_id": r["external_id"],
            "category": r["category"],
            "label_fr": r["label_fr"],
            "reason_fr": r["reason_fr"],
            "evidence_quote": r["evidence_quote"] or "",
            "provider": r["provider"],
            "model": r["model"],
            "generated_at": r["generated_at"],
            "label": "Qualification IA (à vérifier avec la source)",
        }

    def load_observation_diff_ai_map(self, obs_ids: list[int]) -> dict[int, dict[str, Any]]:
        if not obs_ids:
            return {}
        uniq = sorted({int(i) for i in obs_ids})
        out: dict[int, dict[str, Any]] = {}
        with self.db.session() as conn:
            for i in range(0, len(uniq), 400):
                chunk = uniq[i : i + 400]
                ph = ",".join("?" for _ in chunk)
                rows = conn.execute(
                    f"SELECT * FROM observation_diff_ai WHERE obs_id IN ({ph})",
                    chunk,
                ).fetchall()
                for r in rows:
                    out[int(r["obs_id"])] = self._row_to_diff_ai(r)
        return out

    def load_signal_ai_diffs_map(self, signal_keys: list[str]) -> dict[str, list[dict[str, Any]]]:
        if not signal_keys:
            return {}
        keys = list(dict.fromkeys(str(k) for k in signal_keys if k))
        cve_keys = [k for k in keys if k.upper().startswith("CVE-")]
        pre_keys = [k for k in keys if not k.upper().startswith("CVE-")]
        out: dict[str, list[dict[str, Any]]] = {}
        seen: dict[str, set[int]] = {}
        with self.db.session() as conn:
            for i in range(0, len(cve_keys), 300):
                chunk = cve_keys[i : i + 300]
                ph = ",".join("?" for _ in chunk)
                rows = conn.execute(
                    f"""
                    SELECT oc.cve_id AS sig_key, ai.*
                    FROM observation_cves oc
                    JOIN observation_diff_ai ai ON ai.obs_id = oc.obs_id
                    WHERE oc.cve_id IN ({ph})
                    ORDER BY ai.generated_at DESC, ai.obs_id DESC
                    """,
                    chunk,
                ).fetchall()
                for r in rows:
                    sk = str(r["sig_key"])
                    oid = int(r["obs_id"])
                    sb = seen.setdefault(sk, set())
                    if oid in sb or len(out.get(sk, [])) >= 3:
                        continue
                    sb.add(oid)
                    out.setdefault(sk, []).append(self._row_to_diff_ai(r))
            for i in range(0, len(pre_keys), 300):
                chunk = pre_keys[i : i + 300]
                ph = ",".join("?" for _ in chunk)
                rows = conn.execute(
                    f"""
                    SELECT external_id AS sig_key, *
                    FROM observation_diff_ai
                    WHERE external_id IN ({ph})
                    ORDER BY generated_at DESC, obs_id DESC
                    """,
                    chunk,
                ).fetchall()
                for r in rows:
                    sk = str(r["sig_key"])
                    oid = int(r["obs_id"])
                    sb = seen.setdefault(sk, set())
                    if oid in sb or len(out.get(sk, [])) >= 3:
                        continue
                    sb.add(oid)
                    out.setdefault(sk, []).append(self._row_to_diff_ai(r))
        return out

    # ------------------------------------------------------------------
    # Track 3 : Extraction IA de secours (avec citation verbatim)
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_ai_extraction(r: Any) -> dict[str, Any]:
        return {
            "signal_key": r["signal_key"],
            "input_hash": r["input_hash"],
            "provider": r["provider"],
            "model": r["model"],
            "vendor_fr": r["vendor_fr"] or "",
            "product_name": r["product_name"] or "",
            "affected_versions": r["affected_versions"] or "",
            "fixed_version": r["fixed_version"] or "",
            "preconditions_fr": r["preconditions_fr"] or "",
            "impact_hint_fr": r["impact_hint_fr"] or "",
            "evidence_quote": r["evidence_quote"] or "",
            "generated_at": r["generated_at"],
            "label": "Extraction IA (fallback — source citée, non décisionnaire)",
        }

    def get_ai_extraction(self, signal_key: str, input_hash: str) -> dict[str, Any] | None:
        with self.db.session() as conn:
            r = conn.execute(
                "SELECT * FROM signal_ai_extractions WHERE signal_key = ? AND input_hash = ?",
                (signal_key, input_hash),
            ).fetchone()
            return self._row_to_ai_extraction(r) if r else None

    def upsert_ai_extraction(self, row: dict[str, Any]) -> None:
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO signal_ai_extractions(
                    signal_key, input_hash, provider, model,
                    vendor_fr, product_name, affected_versions, fixed_version,
                    preconditions_fr, impact_hint_fr, evidence_quote, generated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    row["signal_key"],
                    row["input_hash"],
                    row["provider"],
                    row["model"],
                    row.get("vendor_fr") or "",
                    row.get("product_name") or "",
                    row.get("affected_versions") or "",
                    row.get("fixed_version") or "",
                    row.get("preconditions_fr") or "",
                    row.get("impact_hint_fr") or "",
                    row["evidence_quote"],
                    row["generated_at"],
                ),
            )

    def load_ai_extractions_map(self, signal_keys: list[str]) -> dict[str, dict[str, Any]]:
        if not signal_keys:
            return {}
        keys = list(dict.fromkeys(str(k) for k in signal_keys if k))
        out: dict[str, dict[str, Any]] = {}
        with self.db.session() as conn:
            for i in range(0, len(keys), 400):
                chunk = keys[i : i + 400]
                ph = ",".join("?" for _ in chunk)
                rows = conn.execute(
                    f"SELECT * FROM signal_ai_extractions WHERE signal_key IN ({ph})",
                    chunk,
                ).fetchall()
                for r in rows:
                    out[str(r["signal_key"])] = self._row_to_ai_extraction(r)
        return out

    # ------------------------------------------------------------------
    # Quota journalier LLM & Synthèse exécutive IA de mise à jour
    # ------------------------------------------------------------------
    def get_llm_daily_calls(self, usage_date: str) -> int:
        with self.db.session() as conn:
            r = conn.execute(
                "SELECT calls_count FROM llm_usage_daily WHERE usage_date = ?", (usage_date[:10],)
            ).fetchone()
            return int(r["calls_count"]) if r else 0

    def increment_llm_daily_calls(self, usage_date: str, count: int = 1) -> int:
        day = usage_date[:10]
        now = utc_now_iso()
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT INTO llm_usage_daily(usage_date, calls_count, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(usage_date) DO UPDATE SET
                    calls_count = llm_usage_daily.calls_count + excluded.calls_count,
                    updated_at = excluded.updated_at
                """,
                (day, max(0, int(count)), now),
            )
            r = conn.execute(
                "SELECT calls_count FROM llm_usage_daily WHERE usage_date = ?", (day,)
            ).fetchone()
            return int(r["calls_count"]) if r else 0

    @staticmethod
    def _row_to_exec_summary(row: Any) -> dict[str, Any]:
        return {
            "run_id": row["run_id"],
            "input_hash": row["input_hash"],
            "provider": row["provider"],
            "model": row["model"],
            "headline_fr": row["headline_fr"],
            "overview_fr": row["overview_fr"],
            "whats_new_fr": _json_loads(row["whats_new_json"], []),
            "watch_focus_fr": row["watch_focus_fr"] or "",
            "generated_at": row["generated_at"],
            "label": "Synthèse IA (à vérifier avec les preuves)",
        }

    def get_exec_summary_by_hash(self, input_hash: str) -> dict[str, Any] | None:
        with self.db.session() as conn:
            r = conn.execute(
                "SELECT * FROM exec_summaries WHERE input_hash = ? ORDER BY generated_at DESC LIMIT 1",
                (input_hash,),
            ).fetchone()
            return self._row_to_exec_summary(r) if r else None

    def get_latest_exec_summary(self) -> dict[str, Any] | None:
        with self.db.session() as conn:
            r = conn.execute(
                "SELECT * FROM exec_summaries ORDER BY generated_at DESC LIMIT 1"
            ).fetchone()
            return self._row_to_exec_summary(r) if r else None

    def upsert_exec_summary(self, row: dict[str, Any]) -> None:
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO exec_summaries(
                    run_id, input_hash, provider, model,
                    headline_fr, overview_fr, whats_new_json, watch_focus_fr, generated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    row["run_id"],
                    row["input_hash"],
                    row["provider"],
                    row["model"],
                    row["headline_fr"],
                    row["overview_fr"],
                    _json_dumps(row.get("whats_new_fr") or []),
                    row.get("watch_focus_fr") or "",
                    row["generated_at"],
                ),
            )

    # ------------------------------------------------------------------
    # FinOps IA : journal des appels, coûts, runs & snapshots OpenRouter
    # ------------------------------------------------------------------
    def record_llm_call(self, row: dict[str, Any]) -> None:
        called_at = str(row.get("called_at") or utc_now_iso())
        usage_date = str(row.get("usage_date") or called_at[:10])[:10]
        prompt_t = max(0, int(row.get("prompt_tokens") or 0))
        comp_t = max(0, int(row.get("completion_tokens") or 0))
        cached_t = max(0, int(row.get("cached_tokens") or 0))
        total_t = max(0, int(row.get("total_tokens") or (prompt_t + comp_t)))
        cost_usd = max(0.0, float(row.get("cost_usd") or 0.0))
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT INTO llm_call_logs(
                    called_at, usage_date, run_id, task_type, signal_key,
                    provider, model_requested, model_used, status, http_status,
                    prompt_tokens, completion_tokens, cached_tokens, total_tokens,
                    cost_usd, cost_source, latency_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    called_at,
                    usage_date,
                    row.get("run_id"),
                    str(row.get("task_type") or "unknown"),
                    row.get("signal_key"),
                    str(row.get("provider") or "openrouter"),
                    str(row.get("model_requested") or ""),
                    str(row.get("model_used") or ""),
                    str(row.get("status") or "ok"),
                    int(row["http_status"]) if row.get("http_status") is not None else None,
                    prompt_t,
                    comp_t,
                    cached_t,
                    total_t,
                    cost_usd,
                    str(row.get("cost_source") or "estimated"),
                    max(0, int(row.get("latency_ms") or 0)),
                ),
            )

    def get_llm_daily_cost_usd(self, usage_date: str) -> float:
        with self.db.session() as conn:
            r = conn.execute(
                "SELECT COALESCE(SUM(cost_usd), 0.0) AS total FROM llm_call_logs WHERE usage_date = ?",
                (usage_date[:10],),
            ).fetchone()
            return float(r["total"]) if r and r["total"] is not None else 0.0

    def list_llm_call_logs(self, since_date: str | None = None, limit: int = 5000) -> list[dict[str, Any]]:
        with self.db.session() as conn:
            if since_date:
                rows = conn.execute(
                    """
                    SELECT * FROM llm_call_logs
                    WHERE usage_date >= ?
                    ORDER BY called_at DESC, id DESC
                    LIMIT ?
                    """,
                    (since_date[:10], max(1, int(limit))),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM llm_call_logs ORDER BY called_at DESC, id DESC LIMIT ?",
                    (max(1, int(limit)),),
                ).fetchall()
            return [dict(r) for r in rows]

    def list_recent_llm_calls(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.db.session() as conn:
            rows = conn.execute(
                "SELECT * FROM llm_call_logs ORDER BY called_at DESC, id DESC LIMIT ?",
                (max(1, int(limit)),),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_llm_all_time_totals(self) -> dict[str, Any]:
        with self.db.session() as conn:
            r = conn.execute(
                """
                SELECT COUNT(*) AS calls,
                       COALESCE(SUM(CASE WHEN status = 'ok' THEN 1 ELSE 0 END), 0) AS ok_calls,
                       COALESCE(SUM(CASE WHEN status != 'ok' THEN 1 ELSE 0 END), 0) AS error_calls,
                       COALESCE(SUM(prompt_tokens), 0) AS prompt_tokens,
                       COALESCE(SUM(completion_tokens), 0) AS completion_tokens,
                       COALESCE(SUM(cached_tokens), 0) AS cached_tokens,
                       COALESCE(SUM(total_tokens), 0) AS total_tokens,
                       COALESCE(SUM(cost_usd), 0.0) AS cost_usd,
                       COALESCE(AVG(NULLIF(latency_ms, 0)), 0.0) AS avg_latency_ms
                FROM llm_call_logs
                """
            ).fetchone()
            return dict(r) if r else {}

    def get_llm_run_aggregates(self, run_id: str) -> dict[str, Any]:
        with self.db.session() as conn:
            r = conn.execute(
                """
                SELECT COUNT(*) AS calls,
                       COALESCE(SUM(prompt_tokens), 0) AS prompt_tokens,
                       COALESCE(SUM(completion_tokens), 0) AS completion_tokens,
                       COALESCE(SUM(cached_tokens), 0) AS cached_tokens,
                       COALESCE(SUM(total_tokens), 0) AS total_tokens,
                       COALESCE(SUM(cost_usd), 0.0) AS cost_usd
                FROM llm_call_logs
                WHERE run_id = ?
                """,
                (run_id,),
            ).fetchone()
            return dict(r) if r else {"calls": 0, "cost_usd": 0.0, "total_tokens": 0}

    def record_llm_run_finops(self, row: dict[str, Any]) -> None:
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO llm_run_finops(
                    run_id, recorded_at, calls_made, cache_hits, cost_usd, estimated_saved_usd
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    str(row["run_id"]),
                    str(row.get("recorded_at") or utc_now_iso()),
                    max(0, int(row.get("calls_made") or 0)),
                    max(0, int(row.get("cache_hits") or 0)),
                    max(0.0, float(row.get("cost_usd") or 0.0)),
                    max(0.0, float(row.get("estimated_saved_usd") or 0.0)),
                ),
            )

    def list_llm_run_finops(self, limit: int = 20) -> list[dict[str, Any]]:
        with self.db.session() as conn:
            rows = conn.execute(
                "SELECT * FROM llm_run_finops ORDER BY recorded_at DESC LIMIT ?",
                (max(1, int(limit)),),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_llm_cache_totals(self) -> dict[str, Any]:
        with self.db.session() as conn:
            r = conn.execute(
                """
                SELECT COALESCE(SUM(calls_made), 0) AS calls_made,
                       COALESCE(SUM(cache_hits), 0) AS cache_hits,
                       COALESCE(SUM(cost_usd), 0.0) AS cost_usd,
                       COALESCE(SUM(estimated_saved_usd), 0.0) AS estimated_saved_usd
                FROM llm_run_finops
                """
            ).fetchone()
            return dict(r) if r else {"calls_made": 0, "cache_hits": 0, "cost_usd": 0.0, "estimated_saved_usd": 0.0}

    def upsert_llm_account_snapshot(self, row: dict[str, Any]) -> None:
        # Sécurité : liste blanche stricte de champs numériques/booléens (aucun label ni fragment de clé)
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO llm_account_snapshots(
                    captured_at, provider, is_free_tier,
                    key_usage_total_usd, key_usage_daily_usd, key_usage_weekly_usd, key_usage_monthly_usd,
                    key_limit_usd, key_limit_remaining_usd,
                    credits_total_usd, credits_used_usd, credits_remaining_usd
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(row.get("captured_at") or utc_now_iso()),
                    str(row.get("provider") or "openrouter"),
                    int(bool(row["is_free_tier"])) if row.get("is_free_tier") is not None else None,
                    row.get("key_usage_total_usd"),
                    row.get("key_usage_daily_usd"),
                    row.get("key_usage_weekly_usd"),
                    row.get("key_usage_monthly_usd"),
                    row.get("key_limit_usd"),
                    row.get("key_limit_remaining_usd"),
                    row.get("credits_total_usd"),
                    row.get("credits_used_usd"),
                    row.get("credits_remaining_usd"),
                ),
            )

    def get_latest_llm_account_snapshot(self) -> dict[str, Any] | None:
        with self.db.session() as conn:
            r = conn.execute(
                "SELECT * FROM llm_account_snapshots ORDER BY captured_at DESC LIMIT 1"
            ).fetchone()
            if not r:
                return None
            d = dict(r)
            d["is_free_tier"] = bool(d["is_free_tier"]) if d.get("is_free_tier") is not None else None
            return d

    # ------------------------------------------------------------------
    # Track 4 : Contradictions multi-sources IA
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_ai_contradiction(r: Any) -> dict[str, Any]:
        return {
            "signal_key": r["signal_key"],
            "input_hash": r["input_hash"],
            "has_contradiction": bool(r["has_contradiction"]),
            "severity": r["severity"] or "none",
            "summary_fr": r["summary_fr"] or "",
            "details": _json_loads(r["details_json"], []),
            "sources_compared": _json_loads(r["sources_compared_json"], []),
            "provider": r["provider"],
            "model": r["model"],
            "generated_at": r["generated_at"],
            "label": "Analyse de cohérence IA (à vérifier avec les sources)",
        }

    def get_ai_contradiction(self, signal_key: str, input_hash: str) -> dict[str, Any] | None:
        with self.db.session() as conn:
            r = conn.execute(
                "SELECT * FROM signal_ai_contradictions WHERE signal_key = ? AND input_hash = ?",
                (signal_key, input_hash),
            ).fetchone()
            return self._row_to_ai_contradiction(r) if r else None

    def upsert_ai_contradiction(self, row: dict[str, Any]) -> None:
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO signal_ai_contradictions(
                    signal_key, input_hash, has_contradiction, severity,
                    summary_fr, details_json, sources_compared_json,
                    provider, model, generated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    row["signal_key"],
                    row["input_hash"],
                    1 if row.get("has_contradiction") else 0,
                    str(row.get("severity") or "none"),
                    str(row.get("summary_fr") or ""),
                    _json_dumps(row.get("details") or []),
                    _json_dumps(row.get("sources_compared") or []),
                    row["provider"],
                    row["model"],
                    row["generated_at"],
                ),
            )

    def load_ai_contradictions_map(self, signal_keys: list[str]) -> dict[str, dict[str, Any]]:
        if not signal_keys:
            return {}
        keys = list(dict.fromkeys(str(k) for k in signal_keys if k))
        out: dict[str, dict[str, Any]] = {}
        with self.db.session() as conn:
            for i in range(0, len(keys), 400):
                chunk = keys[i : i + 400]
                ph = ",".join("?" for _ in chunk)
                rows = conn.execute(
                    f"SELECT * FROM signal_ai_contradictions WHERE signal_key IN ({ph})",
                    chunk,
                ).fetchall()
                for r in rows:
                    out[str(r["signal_key"])] = self._row_to_ai_contradiction(r)
        return out

    # ------------------------------------------------------------------
    # Track 5 : Corrélation IA de campagnes
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_ai_campaigns(r: Any) -> dict[str, Any]:
        return {
            "run_id": r["run_id"],
            "input_hash": r["input_hash"],
            "campaigns": _json_loads(r["campaigns_json"], []),
            "provider": r["provider"],
            "model": r["model"],
            "generated_at": r["generated_at"],
            "label": "Corrélation de campagnes IA (non décisionnaire)",
        }

    def get_ai_campaigns_by_hash(self, input_hash: str) -> dict[str, Any] | None:
        with self.db.session() as conn:
            r = conn.execute(
                "SELECT * FROM ai_campaigns WHERE input_hash = ? ORDER BY generated_at DESC LIMIT 1",
                (input_hash,),
            ).fetchone()
            return self._row_to_ai_campaigns(r) if r else None

    def get_latest_ai_campaigns(self) -> dict[str, Any] | None:
        with self.db.session() as conn:
            r = conn.execute(
                "SELECT * FROM ai_campaigns ORDER BY generated_at DESC LIMIT 1"
            ).fetchone()
            return self._row_to_ai_campaigns(r) if r else None

    def upsert_ai_campaigns(self, row: dict[str, Any]) -> None:
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO ai_campaigns(
                    run_id, input_hash, campaigns_json, provider, model, generated_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    row["run_id"],
                    row["input_hash"],
                    _json_dumps(row.get("campaigns") or []),
                    row["provider"],
                    row["model"],
                    row["generated_at"],
                ),
            )

    # ------------------------------------------------------------------
    # Track 6 : Fiches d'action SOC / détection sourcées verbatim
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_ai_playbook(r: Any) -> dict[str, Any]:
        return {
            "signal_key": r["signal_key"],
            "input_hash": r["input_hash"],
            "version_check_fr": r["version_check_fr"] or "",
            "detection_hints_fr": _json_loads(r["detection_hints_json"], []),
            "remediation_steps_fr": _json_loads(r["remediation_steps_json"], []),
            "evidence_quote": r["evidence_quote"] or "",
            "provider": r["provider"],
            "model": r["model"],
            "generated_at": r["generated_at"],
            "label": "Fiche d'action SOC IA (sourcée, à valider avant action)",
        }

    def get_ai_playbook(self, signal_key: str, input_hash: str) -> dict[str, Any] | None:
        with self.db.session() as conn:
            r = conn.execute(
                "SELECT * FROM signal_ai_playbooks WHERE signal_key = ? AND input_hash = ?",
                (signal_key, input_hash),
            ).fetchone()
            return self._row_to_ai_playbook(r) if r else None

    def upsert_ai_playbook(self, row: dict[str, Any]) -> None:
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO signal_ai_playbooks(
                    signal_key, input_hash, version_check_fr,
                    detection_hints_json, remediation_steps_json, evidence_quote,
                    provider, model, generated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    row["signal_key"],
                    row["input_hash"],
                    str(row.get("version_check_fr") or ""),
                    _json_dumps(row.get("detection_hints_fr") or []),
                    _json_dumps(row.get("remediation_steps_fr") or []),
                    str(row.get("evidence_quote") or ""),
                    row["provider"],
                    row["model"],
                    row["generated_at"],
                ),
            )

    def load_ai_playbooks_map(self, signal_keys: list[str]) -> dict[str, dict[str, Any]]:
        if not signal_keys:
            return {}
        keys = list(dict.fromkeys(str(k) for k in signal_keys if k))
        out: dict[str, dict[str, Any]] = {}
        with self.db.session() as conn:
            for i in range(0, len(keys), 400):
                chunk = keys[i : i + 400]
                ph = ",".join("?" for _ in chunk)
                rows = conn.execute(
                    f"SELECT * FROM signal_ai_playbooks WHERE signal_key IN ({ph})",
                    chunk,
                ).fetchall()
                for r in rows:
                    out[str(r["signal_key"])] = self._row_to_ai_playbook(r)
        return out

    # ------------------------------------------------------------------
    # Track 7 : Synthèse hebdomadaire RSSI / COMEX
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_weekly_rssi(r: Any) -> dict[str, Any]:
        return {
            "iso_week": r["iso_week"],
            "input_hash": r["input_hash"],
            "posture_level": r["posture_level"],
            "headline_fr": r["headline_fr"],
            "executive_summary_fr": r["executive_summary_fr"],
            "top_risks_fr": _json_loads(r["top_risks_json"], []),
            "strategic_actions_fr": _json_loads(r["strategic_actions_json"], []),
            "kpi_snapshot": _json_loads(r["kpi_snapshot_json"], {}),
            "provider": r["provider"],
            "model": r["model"],
            "generated_at": r["generated_at"],
            "label": "Note hebdomadaire RSSI / COMEX (IA — à vérifier)",
        }

    def get_weekly_rssi_brief(self, iso_week: str) -> dict[str, Any] | None:
        with self.db.session() as conn:
            r = conn.execute(
                "SELECT * FROM weekly_rssi_briefs WHERE iso_week = ?",
                (iso_week,),
            ).fetchone()
            return self._row_to_weekly_rssi(r) if r else None

    def get_latest_weekly_rssi_brief(self) -> dict[str, Any] | None:
        with self.db.session() as conn:
            r = conn.execute(
                "SELECT * FROM weekly_rssi_briefs ORDER BY generated_at DESC LIMIT 1"
            ).fetchone()
            return self._row_to_weekly_rssi(r) if r else None

    def upsert_weekly_rssi_brief(self, row: dict[str, Any]) -> None:
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO weekly_rssi_briefs(
                    iso_week, input_hash, posture_level, headline_fr,
                    executive_summary_fr, top_risks_json, strategic_actions_json,
                    kpi_snapshot_json, provider, model, generated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    row["iso_week"],
                    row["input_hash"],
                    row["posture_level"],
                    row["headline_fr"],
                    row["executive_summary_fr"],
                    _json_dumps(row.get("top_risks_fr") or []),
                    _json_dumps(row.get("strategic_actions_fr") or []),
                    _json_dumps(row.get("kpi_snapshot") or {}),
                    row["provider"],
                    row["model"],
                    row["generated_at"],
                ),
            )

