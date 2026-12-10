"""The pure classification behind the release diff (firmsift/diff/compare.py). No database."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from firmsift.diff import compare
from firmsift.diff.collect import JobFindings
from firmsift.schemas import (
    ConfigFinding,
    CveMatch,
    FindingEvidence,
    Job,
    JobSource,
    JobStatus,
    MatchKind,
)


def _match(cve: str, *, score: float = 9.8, verdict: str | None = None) -> CveMatch:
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
        severity="HIGH" if score >= 7 else "MEDIUM",
        cvss_version="3.1",
        published="2020-01-01",
        snapshot_id="deadbeefdeadbeef",
        verdict=verdict,  # type: ignore[arg-type]
    )


def _finding(rule: str, subject: str) -> ConfigFinding:
    return ConfigFinding(
        rule_id=rule,
        subject=subject,
        severity="high",
        confidence="high",
        title=f"{rule} on {subject}",
        detail="detail",
        evidence=[FindingEvidence(path="etc/shadow", line=1, excerpt="masked")],
        rules_version="1",
    )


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


def test_cves_fixed_introduced_and_still_open_with_verdict_change() -> None:
    base = JobFindings(
        cves=[
            _match("CVE-2020-0001", verdict="reachable"),
            _match("CVE-2020-0002", verdict="undecided"),
        ],
        hygiene=[],
    )
    target = JobFindings(
        cves=[_match("CVE-2020-0002", verdict="reachable"), _match("CVE-2020-0003")],
        hygiene=[],
    )
    d = compare.compare(_job("openwrt-19.07.10-x.bin"), _job("openwrt-24.10.8-x.bin"), base, target)
    byid = {e.id: e for e in d.entries}
    assert byid["CVE-2020-0001"].state == "fixed"
    assert byid["CVE-2020-0001"].base_verdict == "reachable"
    assert byid["CVE-2020-0003"].state == "introduced"
    still = byid["CVE-2020-0002"]
    assert still.state == "still_open"
    assert (still.base_verdict, still.target_verdict) == ("undecided", "reachable")
    assert d.counts["fixed"] == 1 and d.counts["introduced"] == 1 and d.counts["still_open"] == 1


def test_hygiene_added_removed_unchanged() -> None:
    base = JobFindings(cves=[], hygiene=[_finding("r1", "root"), _finding("r3", "telnet")])
    target = JobFindings(cves=[], hygiene=[_finding("r1", "root"), _finding("r2", "upnp")])
    d = compare.compare(_job("a"), _job("b"), base, target)
    states = {e.id: e.state for e in d.entries}
    assert states["r1:root"] == "unchanged"
    assert states["r3:telnet"] == "removed"
    assert states["r2:upnp"] == "added"
    assert d.counts["added"] == 1 and d.counts["removed"] == 1 and d.counts["unchanged"] == 1


def test_releases_parsed_and_order_is_deterministic() -> None:
    base = JobFindings(
        cves=[_match("CVE-2020-0009", score=2.0), _match("CVE-2020-0001")], hygiene=[]
    )
    target = JobFindings(cves=[], hygiene=[])
    d = compare.compare(
        _job("openwrt-19.07.10-ath79-x.bin"), _job("openwrt-24.10.8-ath79-x.bin"), base, target
    )
    assert (d.base_release, d.target_release) == ("19.07.10", "24.10.8")
    # Two renders of the same inputs give the same order: high severity (9.8) before low (2.0).
    again = compare.compare(_job("openwrt-19.07.10-x"), _job("openwrt-24.10.8-x"), base, target)
    assert [e.id for e in d.entries] == [e.id for e in again.entries]
    assert d.entries[0].id == "CVE-2020-0001"  # severity high sorts first


def test_no_release_for_non_openwrt_name() -> None:
    d = compare.compare(
        _job("IoTGoat-x.img"), _job("IoTGoat-y.img"), JobFindings([], []), JobFindings([], [])
    )
    assert d.base_release is None and d.target_release is None
