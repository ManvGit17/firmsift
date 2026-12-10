"""The /jobs/{id}/reviews endpoints (firmsift/intake/api.py), with the stores monkeypatched so
no database is needed."""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from firmsift.config import Settings
from firmsift.intake.api import create_app
from firmsift.schemas import Job, JobSource, JobStatus, Review, ReviewCreate
from firmsift.store import jobs as jobs_store
from firmsift.store import reviews as reviews_store


class _FakeConn:
    def execute(self, *_a: object, **_k: object) -> None:
        pass

    @contextmanager
    def transaction(self) -> Iterator[None]:
        yield

    def close(self) -> None:
        pass


def _job() -> Job:
    return Job(
        id=uuid.uuid4(),
        status=JobStatus.SUCCEEDED,
        source=JobSource.UPLOAD,
        original_name="openwrt.bin",
        url=None,
        sha256="0" * 64,
        size=1,
        error_code=None,
        error=None,
        summary={},
        created_at=datetime(2026, 1, 1, tzinfo=UTC),
        started_at=None,
        finished_at=None,
    )


def _client() -> TestClient:
    settings = replace(Settings(), console_dir=Path("/nonexistent-console"))
    return TestClient(create_app(settings, conn_factory=_FakeConn))  # type: ignore[arg-type]


def test_record_review_round_trips(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(jobs_store, "get_job", lambda _c, jid: _job())
    seen: dict[str, ReviewCreate] = {}

    def fake_record(_c: object, job_id: uuid.UUID, review: ReviewCreate) -> Review:
        seen["review"] = review
        return Review(
            job_id=job_id,
            kind=review.kind,
            ref=review.ref,
            subject=review.subject,
            decision=review.decision,
            note=review.note,
            reviewer=review.reviewer,
            decided_at=datetime(2026, 1, 2, tzinfo=UTC),
        )

    monkeypatch.setattr(reviews_store, "record", fake_record)
    job_id = uuid.uuid4()
    r = _client().post(
        f"/jobs/{job_id}/reviews",
        json={"kind": "cve", "ref": "CVE-2020-0001", "subject": "busybox", "decision": "dismiss"},
    )
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["decision"] == "dismiss"
    assert body["ref"] == "CVE-2020-0001"
    assert seen["review"].decision == "dismiss"


def test_record_review_404_when_job_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(jobs_store, "get_job", lambda _c, _jid: None)
    r = _client().post(
        f"/jobs/{uuid.uuid4()}/reviews",
        json={"kind": "cve", "ref": "CVE-2020-0001", "decision": "approve"},
    )
    assert r.status_code == 404


def test_record_review_422_on_bad_decision(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(jobs_store, "get_job", lambda _c, jid: _job())
    r = _client().post(
        f"/jobs/{uuid.uuid4()}/reviews",
        json={"kind": "cve", "ref": "CVE-2020-0001", "decision": "maybe"},
    )
    assert r.status_code == 422


def test_list_reviews(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(jobs_store, "get_job", lambda _c, jid: _job())
    job_id = uuid.uuid4()
    review = Review(
        job_id=job_id,
        kind="hygiene",
        ref="cred.telnet",
        subject="etc/inittab:12",
        decision="approve",
        note=None,
        reviewer="n8n",
        decided_at=datetime(2026, 1, 2, tzinfo=UTC),
    )
    monkeypatch.setattr(reviews_store, "for_job", lambda *a, **k: (1, [review]))
    r = _client().get(f"/jobs/{job_id}/reviews")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total"] == 1
    assert body["items"][0]["ref"] == "cred.telnet"
