"""The reviews store (firmsift/store/reviews.py): upsert and read-back against Postgres."""

from __future__ import annotations

import pytest

from firmsift.schemas import JobSource, ReviewCreate
from firmsift.store import jobs, reviews
from firmsift.store.db import Conn

pytestmark = pytest.mark.db

SHA = "a" * 64


def test_record_and_read_back(conn: Conn) -> None:
    job = jobs.create_job(conn, source=JobSource.UPLOAD, sha256=SHA, size=1)
    stored = reviews.record(
        conn,
        job.id,
        ReviewCreate(kind="cve", ref="CVE-2020-0001", subject="busybox", decision="approve"),
    )
    assert stored.job_id == job.id
    assert stored.decision == "approve"
    assert stored.decided_at is not None

    total, items = reviews.for_job(conn, job.id)
    assert total == 1
    assert items[0].ref == "CVE-2020-0001"
    assert items[0].reviewer is None


def test_second_decision_upserts(conn: Conn) -> None:
    job = jobs.create_job(conn, source=JobSource.UPLOAD, sha256=SHA, size=1)
    reviews.record(
        conn,
        job.id,
        ReviewCreate(
            kind="hygiene", ref="cred.telnet", subject="etc/inittab:12", decision="approve"
        ),
    )
    reviews.record(
        conn,
        job.id,
        ReviewCreate(
            kind="hygiene",
            ref="cred.telnet",
            subject="etc/inittab:12",
            decision="dismiss",
            reviewer="alice",
        ),
    )

    total, items = reviews.for_job(conn, job.id)
    assert total == 1  # the same (kind, ref, subject) updated, not duplicated
    assert items[0].decision == "dismiss"
    assert items[0].reviewer == "alice"


def test_distinct_subjects_are_separate_rows(conn: Conn) -> None:
    job = jobs.create_job(conn, source=JobSource.UPLOAD, sha256=SHA, size=1)
    reviews.record(
        conn, job.id, ReviewCreate(kind="cve", ref="CVE-1", subject="linux", decision="approve")
    )
    reviews.record(
        conn,
        job.id,
        ReviewCreate(kind="cve", ref="CVE-1", subject="linux-backports", decision="dismiss"),
    )
    total, _ = reviews.for_job(conn, job.id)
    assert total == 2  # same CVE, two components -> two decisions
