"""The thin store wiring behind the release diff (firmsift/diff/collect.py). No database: the
stores are monkeypatched, as in test_triage_collect.py."""

from __future__ import annotations

import uuid

import pytest

from firmsift.diff import collect
from firmsift.schemas import ConfigFinding, CveMatch, FindingEvidence, MatchKind
from firmsift.store import findings as findings_store
from firmsift.store import jobs as jobs_store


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


def _finding() -> ConfigFinding:
    return ConfigFinding(
        rule_id="cred.hardcoded_hash",
        subject="root",
        severity="high",
        confidence="high",
        title="t",
        detail="d",
        evidence=[FindingEvidence(path="etc/shadow", line=1, excerpt="masked")],
        rules_version="1",
    )


def test_collect_reads_kept_cves_and_hygiene(monkeypatch: pytest.MonkeyPatch) -> None:
    cves = [_match("CVE-2020-0001")]
    seen: dict[str, object] = {}

    def fake_list_cves(_conn: object, _job_id: object, **kw: object) -> tuple[int, list[CveMatch]]:
        seen["kept"] = kw.get("kept")
        return len(cves), cves

    monkeypatch.setattr(jobs_store, "list_cves", fake_list_cves)
    monkeypatch.setattr(findings_store, "for_job", lambda *a, **k: (1, [_finding()]))

    out = collect.collect(conn=None, job_id=uuid.uuid4())  # type: ignore[arg-type]
    assert [m.cve_id for m in out.cves] == ["CVE-2020-0001"]
    assert out.hygiene[0].rule_id == "cred.hardcoded_hash"
    assert seen["kept"] is True  # only the pairs the filter did not downgrade
