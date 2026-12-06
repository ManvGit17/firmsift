"""Binary analyses, cached by (file SHA-256, analyser id) and shared by every job (ADR 0007)."""

from __future__ import annotations

from uuid import UUID

from psycopg.types.json import Jsonb

from firmsift.schemas import BinaryAnalysis, BinarySummary
from firmsift.store.db import Conn
from firmsift.store.jobs import scrub

ELF_KINDS = ("binary", "library", "kernel_module")


def get(conn: Conn, sha256: str, analyzer: str) -> BinaryAnalysis | None:
    row = conn.execute(
        "SELECT result FROM binary_analyses WHERE sha256 = %s AND analyzer = %s",
        (sha256, analyzer),
    ).fetchone()
    return None if row is None else BinaryAnalysis.model_validate(row["result"])


def latest(conn: Conn, sha256: str) -> BinaryAnalysis | None:
    """The newest analysis of a file, by any analyser version."""
    row = conn.execute(
        "SELECT result FROM binary_analyses WHERE sha256 = %s ORDER BY created DESC LIMIT 1",
        (sha256,),
    ).fetchone()
    return None if row is None else BinaryAnalysis.model_validate(row["result"])


def put(conn: Conn, analysis: BinaryAnalysis) -> None:
    conn.execute(
        "INSERT INTO binary_analyses (sha256, analyzer, status, result, seconds)"
        " VALUES (%s, %s, %s, %s, %s)"
        " ON CONFLICT (sha256, analyzer) DO UPDATE SET status = EXCLUDED.status,"
        " result = EXCLUDED.result, seconds = EXCLUDED.seconds, created = now()",
        (
            analysis.sha256,
            analysis.analyzer,
            analysis.status,
            Jsonb(scrub(analysis.model_dump(mode="json"))),
            analysis.seconds,
        ),
    )
    conn.commit()


def for_job(conn: Conn, job_id: UUID) -> list[BinarySummary]:
    """The job's ELF files that have an analysis (the newest one each), with their components."""
    rows = conn.execute(
        "SELECT f.path, f.rootfs_path, f.kind, f.sha256, b.analyzer, b.status,"
        " b.result->'stats' AS stats, b.result->'limits' AS limits,"
        " COALESCE((SELECT array_agg(c.name ORDER BY c.name) FROM components c"
        "           WHERE c.job_id = f.job_id AND f.rootfs_path = ANY(c.files)), '{}')"
        "   AS components"
        " FROM job_files f"
        " JOIN LATERAL (SELECT analyzer, status, result FROM binary_analyses"
        "               WHERE sha256 = f.sha256 ORDER BY created DESC LIMIT 1) b ON true"
        " WHERE f.job_id = %s AND f.kind = ANY(%s) ORDER BY f.path",
        (job_id, list(ELF_KINDS)),
    )
    return [BinarySummary.model_validate(r) for r in rows]
