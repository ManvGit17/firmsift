"""The /diff endpoint and the /ui static mount (firmsift/intake/api.py), with the stores
monkeypatched so no database or console build is needed."""

from __future__ import annotations

import uuid
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from firmsift.config import Settings
from firmsift.intake.api import create_app
from firmsift.schemas import (
    ConfigFinding,
    CveMatch,
    FindingEvidence,
    Job,
    JobSource,
    JobStatus,
    MatchKind,
)
from firmsift.store import findings as findings_store
from firmsift.store import jobs as jobs_store


class _FakeConn:
    def execute(self, *_a: object, **_k: object) -> None:
        pass  # healthz runs SELECT 1; the diff path never touches the connection

    def close(self) -> None:
        pass


def _job(name: str) -> Job:
    return Job(
        id=uuid.uuid4(),
        status=JobStatus.SUCCEEDED,
        source=JobSource.UPLOAD,
        original_name=name,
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


def _match(cve: str) -> CveMatch:
    return CveMatch(
        bom_ref=f"ref-{cve}",
        component="busybox",
        version="1.30.1",
        cve_id=cve,
        match_kind=MatchKind.IN_RANGE,
        criteria="c",
        version_range=">=1.0 <1.31",
        platform_assumed=False,
        cvss_score=9.8,
        severity="HIGH",
        cvss_version="3.1",
        published="2020-01-01",
        snapshot_id="deadbeefdeadbeef",
        verdict="reachable",
    )


def _finding(rule: str) -> ConfigFinding:
    return ConfigFinding(
        rule_id=rule,
        subject="root",
        severity="high",
        confidence="high",
        title="t",
        detail="d",
        evidence=[FindingEvidence(path="etc/shadow", line=1, excerpt="masked")],
        rules_version="1",
    )


def _client(console_dir: Path) -> TestClient:
    settings = replace(Settings(), console_dir=console_dir)
    return TestClient(create_app(settings, conn_factory=_FakeConn))  # type: ignore[arg-type]


def test_diff_endpoint_classifies(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(jobs_store, "get_job", lambda _c, jid: _job(f"openwrt-x-{jid}.bin"))
    # base has 0001+0002; target has 0002+0003 -> 0001 fixed, 0003 introduced, 0002 still open.
    calls = {"n": 0}

    def fake_list_cves(_c: object, _jid: object, **_k: object) -> tuple[int, list[CveMatch]]:
        calls["n"] += 1
        cves = (
            [_match("CVE-2020-0001"), _match("CVE-2020-0002")]
            if calls["n"] == 1
            else [_match("CVE-2020-0002"), _match("CVE-2020-0003")]
        )
        return len(cves), cves

    monkeypatch.setattr(jobs_store, "list_cves", fake_list_cves)
    monkeypatch.setattr(findings_store, "for_job", lambda *a, **k: (0, []))

    client = _client(tmp_path / "nope")  # no console dir -> no /ui mount
    r = client.get(f"/diff?base={uuid.uuid4()}&target={uuid.uuid4()}")
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["counts"]["fixed"] == 1
    assert d["counts"]["introduced"] == 1
    assert d["counts"]["still_open"] == 1


def test_diff_404_when_job_missing(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(jobs_store, "get_job", lambda _c, _jid: None)
    client = _client(tmp_path / "nope")
    r = client.get(f"/diff?base={uuid.uuid4()}&target={uuid.uuid4()}")
    assert r.status_code == 404


def test_ui_mounts_when_built(tmp_path: Path) -> None:
    (tmp_path / "index.html").write_text("<!doctype html><title>console</title>", encoding="utf-8")
    client = _client(tmp_path)
    r = client.get("/ui/")
    assert r.status_code == 200
    assert "console" in r.text


def test_ui_absent_without_a_build(tmp_path: Path) -> None:
    client = _client(tmp_path / "nope")
    assert client.get("/ui/").status_code == 404
    assert client.get("/healthz").json() == {"status": "ok"}  # API still works
