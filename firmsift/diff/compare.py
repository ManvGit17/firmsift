"""Classify two jobs' kept findings onto a base -> target timeline (Phase 9, ADR 0012).

Pure and deterministic. CVEs are keyed by ``(component, cve_id)``: fixed (in base, gone in
target), introduced (new in target), or still_open (in both, both verdicts carried so a verdict
change is visible). Hygiene findings are keyed by ``(rule_id, subject)``: removed / added /
unchanged. The console only renders; all the judgement is here.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from firmsift.cve.severity import cve_severity
from firmsift.schemas import (
    ConfigFinding,
    CveMatch,
    DiffEntry,
    DiffState,
    Job,
    ReleaseDiff,
    Severity,
)

if TYPE_CHECKING:
    from firmsift.diff.collect import JobFindings

_OPENWRT = re.compile(r"openwrt-(\d+\.\d+\.\d+)-")
_SEV_RANK: dict[Severity, int] = {"high": 0, "medium": 1, "low": 2, "info": 3}
_KIND_RANK = {"cve": 0, "hygiene": 1}
_STATES = ("fixed", "introduced", "still_open", "added", "removed", "unchanged")


def compare(base_job: Job, target_job: Job, base: JobFindings, target: JobFindings) -> ReleaseDiff:
    entries = _cve_entries(base.cves, target.cves) + _hygiene_entries(base.hygiene, target.hygiene)
    entries.sort(key=lambda e: (_SEV_RANK[e.severity], _KIND_RANK[e.kind], e.id, e.subject))
    counts = dict.fromkeys(_STATES, 0)
    for e in entries:
        counts[e.state] += 1
    return ReleaseDiff(
        base_job=base_job.id,
        target_job=target_job.id,
        base_image=base_job.original_name,
        target_image=target_job.original_name,
        base_release=_release(base_job.original_name),
        target_release=_release(target_job.original_name),
        counts=counts,
        entries=entries,
    )


def _release(name: str | None) -> str | None:
    if not name:
        return None
    m = _OPENWRT.search(name)
    return m.group(1) if m else None


def _cve_entries(base: list[CveMatch], target: list[CveMatch]) -> list[DiffEntry]:
    b = {(m.component, m.cve_id): m for m in base}
    t = {(m.component, m.cve_id): m for m in target}
    out: list[DiffEntry] = []
    for key in b.keys() - t.keys():
        out.append(_cve_entry(b[key], None, "fixed"))
    for key in t.keys() - b.keys():
        out.append(_cve_entry(t[key], None, "introduced"))
    for key in b.keys() & t.keys():
        out.append(_cve_entry(t[key], b[key], "still_open"))
    return out


def _cve_entry(current: CveMatch, base: CveMatch | None, state: DiffState) -> DiffEntry:
    # ``current`` is the target match for introduced/still_open and the base match for fixed;
    # severity, cvss and title describe the match that still matters on the newer side.
    fixed = state == "fixed"
    return DiffEntry(
        kind="cve",
        id=current.cve_id,
        subject=current.component,
        title=f"{current.component} {current.cve_id}",
        severity=cve_severity(current),
        state=state,
        base_verdict=base.verdict if base is not None else (current.verdict if fixed else None),
        target_verdict=None if fixed else current.verdict,
        cvss_score=current.cvss_score,
    )


def _hygiene_entries(base: list[ConfigFinding], target: list[ConfigFinding]) -> list[DiffEntry]:
    b = {(f.rule_id, f.subject): f for f in base}
    t = {(f.rule_id, f.subject): f for f in target}
    out: list[DiffEntry] = []
    for key in b.keys() - t.keys():
        out.append(_hygiene_entry(b[key], "removed"))
    for key in t.keys() - b.keys():
        out.append(_hygiene_entry(t[key], "added"))
    for key in b.keys() & t.keys():
        out.append(_hygiene_entry(t[key], "unchanged"))
    return out


def _hygiene_entry(f: ConfigFinding, state: DiffState) -> DiffEntry:
    return DiffEntry(
        kind="hygiene",
        id=f"{f.rule_id}:{f.subject}",
        subject=f.subject,
        title=f.title,
        severity=f.severity,
        state=state,
    )
