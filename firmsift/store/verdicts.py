"""Reachability verdicts of a job's (component, CVE) pairs (ADR 0008)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any
from uuid import UUID

from psycopg.types.json import Jsonb

from firmsift.schemas import Verdict
from firmsift.store.db import Conn
from firmsift.store.jobs import scrub

_COLUMNS = (
    "bom_ref, component, cve_id, verdict, tier, confidence, fix_source, evidence, filter_version"
)


def write(conn: Conn, job_id: UUID, verdicts: Sequence[Verdict]) -> None:
    """Replace the job's verdicts (call inside the caller's transaction)."""
    conn.execute("DELETE FROM cve_verdicts WHERE job_id = %s", (job_id,))
    with conn.cursor() as cur:
        cur.executemany(
            f"INSERT INTO cve_verdicts (job_id, {_COLUMNS})"  # noqa: S608 - constant
            " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            [
                (
                    job_id,
                    scrub(v.bom_ref),
                    scrub(v.component),
                    v.cve_id,
                    v.verdict,
                    v.tier,
                    v.confidence,
                    v.fix_source,
                    Jsonb(scrub(v.evidence)),
                    v.filter_version,
                )
                for v in verdicts
            ],
        )


def replace(conn: Conn, job_id: UUID, verdicts: Sequence[Verdict], summary: dict[str, Any]) -> None:
    """A re-run of the filter on a finished job: swap its verdicts and ``summary.filter``."""
    with conn.transaction():
        write(conn, job_id, verdicts)
        conn.execute(
            "UPDATE jobs SET summary = jsonb_set(summary, '{filter}', %s) WHERE id = %s",
            (Jsonb(scrub(summary)), job_id),
        )


def for_cve(conn: Conn, job_id: UUID, cve_id: str) -> list[Verdict]:
    rows = conn.execute(
        f"SELECT {_COLUMNS} FROM cve_verdicts WHERE job_id = %s AND cve_id = %s"  # noqa: S608
        " ORDER BY bom_ref",
        (job_id, cve_id),
    )
    return [Verdict.model_validate(r) for r in rows]


def all_for_job(conn: Conn, job_id: UUID) -> list[Verdict]:
    rows = conn.execute(
        f"SELECT {_COLUMNS} FROM cve_verdicts WHERE job_id = %s"  # noqa: S608 - constant
        " ORDER BY bom_ref, cve_id",
        (job_id,),
    )
    return [Verdict.model_validate(r) for r in rows]
