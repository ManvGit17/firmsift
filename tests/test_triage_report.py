"""Report assembly and rendering (firmsift/triage/report.py): severity order, counts, and
byte-stable Markdown across runs."""

from __future__ import annotations

from uuid import UUID

from firmsift.schemas import TriageEvidence, TriageItem
from firmsift.triage import report

_JOB = UUID("00000000-0000-0000-0000-000000000001")


def _cve(cve: str, severity: str, score: float) -> TriageItem:
    return TriageItem(
        kind="cve",
        id=cve,
        title=f"busybox {cve}",
        subject="busybox",
        severity=severity,  # type: ignore[arg-type]
        confidence="high",
        description="A flaw.",
        verdict="reachable",
        fix_source="fix_diff",
        cvss_score=score,
        evidence=[TriageEvidence(label="verdict", value="present", source="reachability")],
    )


def _hygiene(sev: str) -> TriageItem:
    return TriageItem(
        kind="hygiene",
        id=f"svc.telnet:telnetd-{sev}",
        title="telnet enabled",
        subject="telnetd",
        severity=sev,  # type: ignore[arg-type]
        confidence="high",
        description="telnetd at boot.",
        evidence=[
            TriageEvidence(
                label="file", value="etc/rc.d/S50telnet", source="hygiene", untrusted=True
            )
        ],
    )


def test_build_counts_and_writer() -> None:
    items = [_cve("CVE-2020-0001", "high", 9.0), _hygiene("medium"), _hygiene("low")]
    rep = report.build(_JOB, "image.bin", items, "template")
    assert rep.counts == {"high": 1, "medium": 1, "low": 1}
    assert rep.writer == "template"
    assert len(rep.notes) == 3


def test_render_is_severity_ordered_and_deterministic() -> None:
    items = [_hygiene("low"), _cve("CVE-2020-0001", "high", 9.0), _hygiene("medium")]
    prov = {"writer": "template", "min_score": 7.0}
    rep = report.build(_JOB, "image.bin", items, "template", provenance=prov)
    text = report.render_markdown(rep)
    assert (
        report.render_markdown(report.build(_JOB, "image.bin", items, "template", provenance=prov))
        == text
    )
    high = text.index("## HIGH")
    medium = text.index("## MEDIUM")
    low = text.index("## LOW")
    assert high < medium < low
    assert "- min_score: `7.0`" in text  # provenance footer, sorted keys
    assert "CVE-2020-0001" in text
