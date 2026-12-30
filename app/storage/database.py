"""Gestion de la connexion SQLite (WAL, clés étrangères) et migrations versionnées."""

from __future__ import annotations

import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def sanitize_fts5_query(raw_query: str) -> str:
    """Échappe une requête utilisateur pour SQLite FTS5 (notamment les tirets des CVE).

    Exemple : ``CVE-2026-1234`` devient ``"CVE-2026-1234"`` afin que ``-`` ne soit
    pas interprété comme un opérateur NOT par FTS5.
    """
    cleaned = (raw_query or "").strip()
    if not cleaned:
        return ""
    tokens = re.findall(r'[A-Za-zÀ-ÿ0-9_.\-/:*]+', cleaned)
    if not tokens:
        return ""
    parts: list[str] = []
    for tok in tokens:
        prefix = tok.endswith("*") and len(tok) > 1
        core = tok[:-1] if prefix else tok
        core = core.replace('"', "")
        if not core:
            continue
        if prefix and re.match(r"^[A-Za-zÀ-ÿ0-9_]+$", core):
            parts.append(f'"{core}"*')
        else:
            parts.append(f'"{core}"')
    return " AND ".join(parts)


class Database:
    """Wrapper SQLite sécurisé avec WAL, migrations automatiques et FTS5."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    @contextmanager
    def session(self) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self.session() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version TEXT PRIMARY KEY,
                    applied_at TEXT NOT NULL
                )
                """
            )
            applied = {
                row["version"]
                for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
            }
            migration_files = sorted(MIGRATIONS_DIR.glob("*.sql"))
            for path in migration_files:
                version = path.stem
                if version in applied:
                    continue
                sql = path.read_text(encoding="utf-8")
                # executescript commits implicitly in sqlite3; run inside clean sequence
                conn.executescript(sql)
                conn.execute("PRAGMA foreign_keys=ON;")
                conn.execute(
                    "INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)",
                    (version, utc_now_iso()),
                )

    def applied_migrations(self) -> list[str]:
        with self.session() as conn:
            rows = conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall()
            return [r["version"] for r in rows]

    def rebuild_fts(self) -> None:
        with self.session() as conn:
            conn.execute("DELETE FROM signals_fts")
            conn.execute(
                """
                INSERT INTO signals_fts(
                    signal_key, cve_id, title, summary,
                    root_vendor, root_product, downstream_vendors, cwes, sources
                )
                SELECT
                    signal_key, COALESCE(cve_id,''), COALESCE(title,''), COALESCE(summary,''),
                    COALESCE(root_vendor,''), COALESCE(root_product,''),
                    COALESCE(downstream_vendors_json,''), COALESCE(cwes_json,''), COALESCE(sources_json,'')
                FROM signals
                """
            )
