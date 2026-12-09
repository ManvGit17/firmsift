"""The pure join and scoping behind triage collection (firmsift/triage/collect.py) and the
closed-world packet (evidence.py). No database: the DB glue is a thin wrapper over these."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest

from firmsift.config import Settings
from firmsift.schemas import (
    ConfigFinding,
    CveMatch,
    FindingEvidence,
    Job,
    JobSource,
    JobStatus,
    MatchKind,
    Verdict,
)
from firmsift.store import findings as findings_store
from firmsift.store import jobs as jobs_store
from firmsift.store import verdicts as verdicts_store
from firmsift.triage import collect, evidence


def _match(cve: str, *, score: float | None, verdict: str | None = None) -> CveMatch:
    return CveMatch(
        bom_ref=f"ref-{cve}",
        component="busybox",
        version="1.30.1",
        cve_id=cve,
        match_kind=MatchKind.IN_RANGE,
        criteria="cpe:2.3:a:busybox:busybox",
        version_range=">=1.0 <1.31",
        platform_assumed=False,
        cvss_score=score,
        severity="HIGH" if (score or 0) >= 7 else "MEDIUM",
        cvss_version="3.1",
        published="2020-01-01",
        snapshot_id="deadbeefdeadbeef",
        verdict=verdict,  # type: ignore[arg-type]
    )


def _verdict(cve: str, verdict: str) -> Verdict:
    return Verdict(
        bom_ref=f"ref-{cve}",
        component="busybox",
        cve_id=cve,
        verdict=verdict,  # type: ignore[arg-type]
        tier=4,
        confidence="high",
        fix_source="fix_diff",
        evidence={"reason": "applet httpd is in busybox"},
        filter_version="2",
    )


def _finding() -> ConfigFinding:
    return ConfigFinding(
        rule_id="cred.hardcoded_hash",
        subject="root",
        severity="high",
        confidence="high",
        title="Hard-coded password hash for root",
        detail="etc/shadow ships an md5crypt hash for a login account.",
        evidence=[FindingEvidence(path="etc/shadow", line=1, excerpt="root:$1$...:md5crypt")],
        rules_version="1",
    )


def test_scope_keeps_present_and_high_score_caps_and_ranks() -> None:
    settings = Settings()
    kept = [
        _match("CVE-2020-0001", score=2.0),  # low score, no verdict -> dropped
        _match("CVE-2020-0002", score=2.0, verdict="present"),  # present -> kept
        _match("CVE-2020-0003", score=9.8),  # high score -> kept
    ]
    chosen = collect._scope(kept, {}, settings)
    ids = {m.cve_id for m in chosen}
    assert ids == {"CVE-2020-0002", "CVE-2020-0003"}
    # ranked by severity: the 9.8 (high) comes before the 2.0 present (low).
    assert chosen[0].cve_id == "CVE-2020-0003"


def test_scope_cap() -> None:
    settings = Settings()
    kept = [_match(f"CVE-2020-01{i:02d}", score=9.0) for i in range(60)]
    assert len(collect._scope(kept, {}, settings)) == settings.triage_max_items


def test_cve_item_carries_verdict_evidence_and_marks_component_untrusted() -> None:
    m = _match("CVE-2020-0003", score=9.8, verdict="reachable")
    item = collect._cve_item(m, _verdict("CVE-2020-0003", "reachable"), "A heap overflow in httpd.")
    assert item.kind == "cve"
    assert item.verdict == "reachable"
    assert item.description == "A heap overflow in httpd."
    comp = next(e for e in item.evidence if e.label == "component")
    assert comp.untrusted is True  # firmware-derived
    verdict_ev = next(e for e in item.evidence if e.label == "verdict")
    assert "applet httpd is in busybox" in verdict_ev.value


def test_hygiene_item_untrusted_file_evidence() -> None:
    item = collect._hygiene_item(_finding())
    assert item.kind == "hygiene"
    assert item.id == "cred.hardcoded_hash:root"
    assert item.severity == "high"
    assert item.evidence[0].untrusted is True
    assert "etc/shadow:1" in item.evidence[0].value


def test_packet_closes_the_cve_set() -> None:
    cve = collect._cve_item(_match("CVE-2020-0003", score=9.8), None, None)
    assert evidence.packet(cve).allowed_cve_ids == ["CVE-2020-0003"]
    hyg = collect._hygiene_item(_finding())
    assert evidence.packet(hyg).allowed_cve_ids == []  # a hygiene note may name no CVE


def _job() -> Job:
    return Job(
        id=uuid.uuid4(),
        status=JobStatus.SUCCEEDED,
        source=JobSource.UPLOAD,
        original_name="image.bin",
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


def test_collect_wires_the_stores_hygiene_first_then_scoped_cves(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    kept = [
        _match("CVE-2020-0003", score=9.8, verdict="reachable"),
        _match("CVE-2020-0001", score=2.0),
    ]
    monkeypatch.setattr(jobs_store, "list_cves", lambda *a, **k: (len(kept), kept))
    monkeypatch.setattr(
        verdicts_store, "all_for_job", lambda *a, **k: [_verdict("CVE-2020-0003", "reachable")]
    )
    monkeypatch.setattr(findings_store, "for_job", lambda *a, **k: (1, [_finding()]))
    monkeypatch.setattr(
        collect, "_descriptions", lambda s, m: {"CVE-2020-0003": "A heap overflow."}
    )

    items = collect.collect(conn=None, job=_job(), settings=Settings())  # type: ignore[arg-type]
    kinds = [it.kind for it in items]
    assert kinds[0] == "hygiene"  # hygiene findings come first
    cve_items = [it for it in items if it.kind == "cve"]
    # Only the scoped CVE (present/reachable or high score) is kept; the low one is dropped.
    assert [it.id for it in cve_items] == ["CVE-2020-0003"]
    assert cve_items[0].description == "A heap overflow."
