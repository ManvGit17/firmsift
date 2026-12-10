"""Human review decisions on a job's findings (Phase 10, ADR 0013).

A separate, persisted human layer: recording a decision here never changes the reachability
filter's own verdict (``store/verdicts.py``). Keyed by (kind, ref, subject) like the diff, so a
re-click upserts rather than duplicates.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from firmsift.schemas import Review, ReviewCreate
from firmsift.store.db import Conn
from firmsift.store.jobs import scrub

_COLUMNS = "kind, ref, subject, decision, note, reviewer, decided_at"


def record(conn: Conn, job_id: UUID, review: ReviewCreate) -> Review:
    """Insert or update the decision on one finding; return the stored row."""
    row = conn.execute(
        "INSERT INTO reviews (job_id, kind, ref, subject, decision, note, reviewer)"  # noqa: S608
        " VALUES (%s, %s, %s, %s, %s, %s, %s)"
        " ON CONFLICT (job_id, kind, ref, subject) DO UPDATE SET"
        " decision = EXCLUDED.decision, note = EXCLUDED.note,"
        " reviewer = EXCLUDED.reviewer, decided_at = now()"
        f" RETURNING {_COLUMNS}",
        (
            job_id,
            review.kind,
            scrub(review.ref),
            scrub(review.subject),
            review.decision,
            scrub(review.note),
            scrub(review.reviewer),
        ),
    ).fetchone()
    assert row is not None  # noqa: S101 - RETURNING always yields the upserted row
    return _row(job_id, row)


def for_job(conn: Conn, job_id: UUID, *, limit: int = 500) -> tuple[int, list[Review]]:
    """The job's recorded decisions, newest first."""
    count_row = conn.execute(
        "SELECT count(*) AS n FROM reviews WHERE job_id = %s", (job_id,)
    ).fetchone()
    total = count_row["n"] if count_row else 0
    rows = conn.execute(
        f"SELECT {_COLUMNS} FROM reviews WHERE job_id = %s"  # noqa: S608 - constant columns
        " ORDER BY decided_at DESC, ref, subject LIMIT %s",
        (job_id, limit),
    ).fetchall()
    return total, [_row(job_id, r) for r in rows]


def _row(job_id: UUID, row: Any) -> Review:
    return Review(
        job_id=job_id,
        kind=row["kind"],
        ref=row["ref"],
        subject=row["subject"],
        decision=row["decision"],
        note=row["note"],
        reviewer=row["reviewer"],
        decided_at=row["decided_at"],
    )
