"""Connections and the migration runner.

Migrations are numbered plain-SQL files in ``migrations/``, applied in order and recorded
in ``schema_migrations`` (ADR 0004). A schema name can be given so tests run in a
throw-away schema without touching the dev data.
"""

from __future__ import annotations

import re
from pathlib import Path

import psycopg
from psycopg.rows import DictRow, dict_row

MIGRATIONS_DIR = Path(__file__).with_name("migrations")
_SCHEMA = re.compile(r"[a-z_][a-z0-9_]{0,62}")
_MIGRATION_LOCK = 0x46534D47  # "FSMG": serialises concurrent migrators

Conn = psycopg.Connection[DictRow]


def connect(database_url: str, schema: str | None = None) -> Conn:
    options = None
    if schema is not None:
        if not _SCHEMA.fullmatch(schema):
            raise ValueError(f"invalid schema name {schema!r}")
        options = f"-c search_path={schema}"
    return psycopg.connect(database_url, row_factory=dict_row, options=options)


def migrate(conn: Conn) -> list[str]:
    """Apply pending migrations; return the versions applied."""
    applied_now: list[str] = []
    with conn.transaction():
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (_MIGRATION_LOCK,))
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations ("
            " version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())"
        )
        done = {row["version"] for row in conn.execute("SELECT version FROM schema_migrations")}
        for path in sorted(MIGRATIONS_DIR.glob("*.sql")):
            if path.stem in done:
                continue
            # Trusted, repo-controlled SQL; several statements, so no parameters.
            conn.execute(path.read_text(encoding="utf-8"))
            conn.execute("INSERT INTO schema_migrations (version) VALUES (%s)", (path.stem,))
            applied_now.append(path.stem)
    return applied_now
