"""Job repository. Postgres is also the queue: ``claim_next`` uses ``FOR UPDATE SKIP LOCKED``."""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Sequence
from typing import Any
from uuid import UUID

from psycopg.types.json import Jsonb

from firmsift.schemas import (
    Component,
    ComponentPage,
    ConfigFinding,
    CveMatch,
    FileKind,
    FilePage,
    Job,
    JobFile,
    JobSource,
    JobStatus,
    MatchKind,
    Verdict,
)
from firmsift.store.db import Conn

ACTIVE = (
    JobStatus.FETCHING,
    JobStatus.UNPACKING,
    JobStatus.WALKING,
    JobStatus.IDENTIFYING,
    JobStatus.MATCHING,
    JobStatus.ANALYZING,
)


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


def claim(conn: Conn, job_id: UUID) -> Job | None:
    """Mark one specific queued job started (the ``firmsift sbom`` command runs it inline)."""
    row = conn.execute(
        "UPDATE jobs SET status = CASE source WHEN 'url' THEN 'fetching' ELSE 'unpacking' END,"
        " started_at = now() WHERE id = %s AND status = 'queued' RETURNING *",
        (job_id,),
    ).fetchone()
    conn.commit()
    return None if row is None else Job.model_validate(row)


def latest_succeeded(conn: Conn, sha256: str) -> Job | None:
    row = conn.execute(
        "SELECT * FROM jobs WHERE sha256 = %s AND status = 'succeeded'"
        " ORDER BY finished_at DESC LIMIT 1",
        (sha256,),
    ).fetchone()
    return None if row is None else Job.model_validate(row)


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


def finish_ok(  # noqa: PLR0913, PLR0917 - one row-writer for every post-unpack stage
    conn: Conn,
    job_id: UUID,
    summary: dict[str, Any],
    files: Iterable[JobFile],
    components: Sequence[Component] = (),
    sbom: dict[str, Any] | None = None,
    matches: Sequence[CveMatch] = (),
    verdicts: Sequence[Verdict] = (),
    findings: Sequence[ConfigFinding] = (),
) -> None:
    """Store the inventory, components, SBOM, CVE matches, verdicts and config findings."""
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
        _write_identification(conn, job_id, components, sbom)
        _write_matches(conn, job_id, matches)
        from firmsift.store import findings as finding_store  # noqa: PLC0415 - cycle
        from firmsift.store import verdicts as verdict_store  # noqa: PLC0415 - cycle

        verdict_store.write(conn, job_id, verdicts)
        finding_store.write(conn, job_id, findings)
        conn.execute(
            "UPDATE jobs SET status = 'succeeded', summary = %s, finished_at = now() WHERE id = %s",
            (Jsonb(scrub(summary)), job_id),
        )


def _write_identification(
    conn: Conn, job_id: UUID, components: Sequence[Component], sbom: dict[str, Any] | None
) -> None:
    conn.execute("DELETE FROM components WHERE job_id = %s", (job_id,))
    conn.execute("DELETE FROM sboms WHERE job_id = %s", (job_id,))
    with conn.cursor() as cur:
        cur.executemany(
            "INSERT INTO components (job_id, bom_ref, name, version, version_kind, type, cpe,"
            " cpe_source, purl, confidence, methods, packages, files, properties)"
            " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            [
                (
                    job_id,
                    scrub(c.bom_ref),
                    scrub(c.name),
                    scrub(c.version),
                    c.version_kind,
                    c.type,
                    scrub(c.cpe),
                    c.cpe_source,
                    scrub(c.purl),
                    c.confidence,
                    Jsonb(scrub([m.model_dump() for m in c.methods])),
                    scrub(c.packages),
                    scrub(c.files),
                    Jsonb(scrub(c.properties)),
                )
                for c in components
            ],
        )
    if sbom is not None:
        conn.execute(
            "INSERT INTO sboms (job_id, spec_version, document) VALUES (%s, %s, %s)",
            (job_id, str(sbom.get("specVersion", "")), Jsonb(scrub(sbom))),
        )


def _write_matches(conn: Conn, job_id: UUID, matches: Sequence[CveMatch]) -> None:
    # New matches make the old verdicts stale: run the filter again (`firmsift filter`).
    conn.execute("DELETE FROM cve_verdicts WHERE job_id = %s", (job_id,))
    conn.execute("DELETE FROM cve_matches WHERE job_id = %s", (job_id,))
    with conn.cursor() as cur:
        cur.executemany(
            "INSERT INTO cve_matches (job_id, bom_ref, component, version, cve_id, match_kind,"
            " criteria, version_range, platform_assumed, cvss_score, severity, cvss_version,"
            " published, snapshot_id)"
            " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            [
                (
                    job_id,
                    scrub(m.bom_ref),
                    scrub(m.component),
                    scrub(m.version),
                    m.cve_id,
                    m.match_kind,
                    scrub(m.criteria),
                    m.version_range,
                    m.platform_assumed,
                    m.cvss_score,
                    m.severity,
                    m.cvss_version,
                    m.published,
                    m.snapshot_id,
                )
                for m in matches
            ],
        )


def replace_identification(
    conn: Conn,
    job_id: UUID,
    components: Sequence[Component],
    sbom: dict[str, Any],
    identify_summary: dict[str, Any],
    matches: Sequence[CveMatch] = (),
    cve_summary: dict[str, Any] | None = None,
) -> None:
    """Re-identification of a finished job: swap components, SBOM, matches and summaries."""
    with conn.transaction():
        _write_identification(conn, job_id, components, sbom)
        _write_matches(conn, job_id, matches)
        conn.execute(
            "UPDATE jobs SET summary = jsonb_set(summary, '{identify}', %s) WHERE id = %s",
            (Jsonb(scrub(identify_summary)), job_id),
        )
        if cve_summary is not None:
            _set_cve_summary(conn, job_id, cve_summary)


def _set_cve_summary(conn: Conn, job_id: UUID, cve_summary: dict[str, Any]) -> None:
    conn.execute(
        "UPDATE jobs SET summary = jsonb_set(summary, '{cve}', %s) WHERE id = %s",
        (Jsonb(scrub(cve_summary)), job_id),
    )


def replace_matches(
    conn: Conn, job_id: UUID, matches: Sequence[CveMatch], cve_summary: dict[str, Any]
) -> None:
    """Re-matching of a finished job against another (or a newer) NVD snapshot."""
    with conn.transaction():
        _write_matches(conn, job_id, matches)
        _set_cve_summary(conn, job_id, cve_summary)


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


def all_files(conn: Conn, job_id: UUID) -> list[JobFile]:
    rows = conn.execute(
        "SELECT path, rootfs, rootfs_path, kind, size, mode, sha256, link_target, flags, detail"
        " FROM job_files WHERE job_id = %s ORDER BY path",
        (job_id,),
    )
    return [JobFile.model_validate(r) for r in rows]


def list_components(
    conn: Conn,
    job_id: UUID,
    *,
    with_cpe: bool | None = None,
    limit: int = 500,
    offset: int = 0,
) -> ComponentPage:
    params = (job_id, with_cpe, with_cpe)
    total_row = conn.execute(
        "SELECT count(*) AS n FROM components WHERE job_id = %s"
        " AND (%s::boolean IS NULL OR (cpe IS NOT NULL) = %s)",
        params,
    ).fetchone()
    rows = conn.execute(
        "SELECT bom_ref, name, version, version_kind, type, cpe, cpe_source, purl, confidence,"
        " methods, packages, files, properties FROM components WHERE job_id = %s"
        " AND (%s::boolean IS NULL OR (cpe IS NOT NULL) = %s)"
        " ORDER BY bom_ref LIMIT %s OFFSET %s",
        (*params, limit, offset),
    )
    return ComponentPage(
        job_id=job_id,
        total=0 if total_row is None else int(total_row["n"]),
        offset=offset,
        limit=limit,
        items=[Component.model_validate(r) for r in rows],
    )


def get_sbom(conn: Conn, job_id: UUID) -> dict[str, Any] | None:
    row = conn.execute("SELECT document FROM sboms WHERE job_id = %s", (job_id,)).fetchone()
    if row is None:
        return None
    document: dict[str, Any] = row["document"]
    return document


_CVE_COLUMNS = (
    "bom_ref, component, version, cve_id, match_kind, criteria, version_range,"
    " platform_assumed, cvss_score, severity, cvss_version, published, snapshot_id"
)
_CVE_JOINED = (
    "m.bom_ref, m.component, m.version, m.cve_id, m.match_kind, m.criteria, m.version_range,"
    " m.platform_assumed, m.cvss_score, m.severity, m.cvss_version, m.published, m.snapshot_id,"
    " v.verdict, v.tier, v.confidence"
)
# Verdicts that keep a pair on the list; a pair without a verdict is kept too.
_KEPT_SQL = "(v.verdict IS NULL OR v.verdict IN ('present', 'reachable', 'undecided'))"


def list_cves(  # noqa: PLR0913 - one keyword per API filter
    conn: Conn,
    job_id: UUID,
    *,
    component: str | None = None,
    match_kind: MatchKind | None = None,
    min_score: float | None = None,
    verdict: str | None = None,
    kept: bool | None = None,
    limit: int = 500,
    offset: int = 0,
) -> tuple[int, list[CveMatch]]:
    """A page of a job's CVE matches (filtered by component name or bom-ref, kind, score,
    and the reachability filter's verdict; ``kept`` keeps the pairs it did not downgrade)."""
    kept_sql = "" if kept is None else (f" AND {_KEPT_SQL}" if kept else f" AND NOT {_KEPT_SQL}")
    where = (
        " FROM cve_matches m LEFT JOIN cve_verdicts v"
        " ON v.job_id = m.job_id AND v.bom_ref = m.bom_ref AND v.cve_id = m.cve_id"
        " WHERE m.job_id = %s"
        " AND (%s::text IS NULL OR m.component = %s OR m.bom_ref = %s)"
        " AND (%s::text IS NULL OR m.match_kind = %s)"
        " AND (%s::double precision IS NULL OR m.cvss_score >= %s)"
        " AND (%s::text IS NULL OR v.verdict = %s)" + kept_sql
    )
    params = (
        job_id, component, component, component, match_kind, match_kind, min_score, min_score,
        verdict, verdict,
    )  # fmt: skip
    total_row = conn.execute("SELECT count(*) AS n" + where, params).fetchone()
    rows = conn.execute(
        f"SELECT {_CVE_JOINED}{where} ORDER BY m.bom_ref, m.cve_id LIMIT %s OFFSET %s",
        (*params, limit, offset),
    )
    total = 0 if total_row is None else int(total_row["n"])
    return total, [CveMatch.model_validate(r) for r in rows]


def all_cves(conn: Conn, job_id: UUID) -> list[CveMatch]:
    rows = conn.execute(
        f"SELECT {_CVE_COLUMNS} FROM cve_matches WHERE job_id = %s"  # noqa: S608 - constant
        " ORDER BY bom_ref, cve_id",
        (job_id,),
    )
    return [CveMatch.model_validate(r) for r in rows]


def set_analysis_summary(conn: Conn, job_id: UUID, analysis: dict[str, Any]) -> None:
    conn.execute(
        "UPDATE jobs SET summary = jsonb_set(summary, '{analysis}', %s) WHERE id = %s",
        (Jsonb(scrub(analysis)), job_id),
    )
    conn.commit()
