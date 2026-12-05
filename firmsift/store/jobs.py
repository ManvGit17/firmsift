"""Job repository. Postgres is also the queue: ``claim_next`` uses ``FOR UPDATE SKIP LOCKED``."""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from typing import Any
from uuid import UUID

from psycopg.types.json import Jsonb

from firmsift.schemas import FileKind, FilePage, Job, JobFile, JobSource, JobStatus
from firmsift.store.db import Conn

ACTIVE = (JobStatus.FETCHING, JobStatus.UNPACKING, JobStatus.WALKING)


def scrub(value: Any) -> Any:
    """Make strings safe for Postgres text/jsonb, which reject NUL characters."""
    if isinstance(value, str):
        return value.replace("\x00", "\\x00")
    if isinstance(value, dict):
        return {scrub(k): scrub(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [scrub(v) for v in value]
    return value


def create_job(
    conn: Conn,
    *,
    source: JobSource,
    sha256: str,
    size: int | None,
    original_name: str | None = None,
    url: str | None = None,
) -> Job:
    job_id = uuid.uuid4()
    row = conn.execute(
        "INSERT INTO jobs (id, status, source, original_name, url, sha256, size)"
        " VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING *",
        (job_id, JobStatus.QUEUED, source, scrub(original_name), url, sha256, size),
    ).fetchone()
    conn.commit()
    if row is None:
        raise RuntimeError("INSERT ... RETURNING returned no row")
    return Job.model_validate(row)


def get_job(conn: Conn, job_id: UUID) -> Job | None:
    row = conn.execute("SELECT * FROM jobs WHERE id = %s", (job_id,)).fetchone()
    return None if row is None else Job.model_validate(row)


def list_jobs(conn: Conn, limit: int = 50) -> list[Job]:
    rows = conn.execute("SELECT * FROM jobs ORDER BY created_at DESC LIMIT %s", (limit,))
    return [Job.model_validate(r) for r in rows]


def claim_next(conn: Conn) -> Job | None:
    """Atomically take the oldest queued job and mark it started."""
    row = conn.execute(
        "UPDATE jobs SET status = CASE source WHEN 'url' THEN 'fetching' ELSE 'unpacking' END,"
        " started_at = now()"
        " WHERE id = (SELECT id FROM jobs WHERE status = 'queued'"
        "             ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT 1)"
        " RETURNING *"
    ).fetchone()
    conn.commit()
    return None if row is None else Job.model_validate(row)


def set_status(conn: Conn, job_id: UUID, status: JobStatus, *, volume: str | None = None) -> None:
    conn.execute(
        "UPDATE jobs SET status = %s, volume = COALESCE(%s, volume) WHERE id = %s",
        (status, volume, job_id),
    )
    conn.commit()


def finish_ok(conn: Conn, job_id: UUID, summary: dict[str, Any], files: Iterable[JobFile]) -> None:
    with conn.transaction():
        conn.execute("DELETE FROM job_files WHERE job_id = %s", (job_id,))
        with conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO job_files (job_id, path, rootfs, rootfs_path, kind, size, mode,"
                " sha256, link_target, flags, detail)"
                " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                [
                    (
                        job_id,
                        scrub(f.path),
                        scrub(f.rootfs),
                        scrub(f.rootfs_path),
                        f.kind,
                        f.size,
                        f.mode,
                        f.sha256,
                        scrub(f.link_target),
                        f.flags,
                        None if f.detail is None else Jsonb(scrub(f.detail)),
                    )
                    for f in files
                ],
            )
        conn.execute(
            "UPDATE jobs SET status = 'succeeded', summary = %s, finished_at = now() WHERE id = %s",
            (Jsonb(scrub(summary)), job_id),
        )


def finish_failed(
    conn: Conn, job_id: UUID, code: str, message: str, summary: dict[str, Any] | None = None
) -> None:
    conn.rollback()  # discard anything half-done on this connection
    conn.execute(
        "UPDATE jobs SET status = 'failed', error_code = %s, error = %s,"
        " summary = %s, finished_at = now() WHERE id = %s",
        (code, scrub(message)[:4000], Jsonb(scrub(summary or {})), job_id),
    )
    conn.commit()


def fail_abandoned(conn: Conn) -> int:
    """Mark jobs left active by a worker that died as failed. Called at worker start-up."""
    cur = conn.execute(
        "UPDATE jobs SET status = 'failed', error_code = 'worker_restarted',"
        " error = 'the worker stopped while this job was running', finished_at = now()"
        " WHERE status = ANY(%s)",
        ([s.value for s in ACTIVE],),
    )
    conn.commit()
    return cur.rowcount


def list_files(
    conn: Conn,
    job_id: UUID,
    *,
    kind: FileKind | None = None,
    rootfs_only: bool = False,
    limit: int = 500,
    offset: int = 0,
) -> FilePage:
    params = (job_id, kind, kind, rootfs_only)
    total_row = conn.execute(
        "SELECT count(*) AS n FROM job_files WHERE job_id = %s"
        " AND (%s::text IS NULL OR kind = %s) AND (NOT %s OR rootfs IS NOT NULL)",
        params,
    ).fetchone()
    rows = conn.execute(
        "SELECT path, rootfs, rootfs_path, kind, size, mode, sha256, link_target, flags, detail"
        " FROM job_files WHERE job_id = %s"
        " AND (%s::text IS NULL OR kind = %s) AND (NOT %s OR rootfs IS NOT NULL)"
        " ORDER BY path LIMIT %s OFFSET %s",
        (*params, limit, offset),
    )
    return FilePage(
        job_id=job_id,
        total=0 if total_row is None else int(total_row["n"]),
        offset=offset,
        limit=limit,
        items=[JobFile.model_validate(r) for r in rows],
    )
