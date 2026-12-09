"""Gather a job's kept findings into one ordered list of ``TriageItem`` (Phase 8, ADR 0011).

Pure assembly over already-stored pipeline data: the reachability verdicts (Phase 5), the
config/hygiene findings (Phase 7) and the NVD descriptions of the matched CVEs. Nothing new is
computed about the firmware here, and no firmware is read; this only joins and scopes what the
earlier stages produced, so the triage writer has a closed, grounded set to work from.

Scope (kept findings can be thousands for a kernel): every hygiene finding, plus the kept CVEs
that are either confidently present/reachable or score at least ``triage_min_score``, ranked by
severity and capped at ``triage_max_items``. The cap and threshold are settings.
"""

from __future__ import annotations

from typing import TYPE_CHECKING
from uuid import UUID

from firmsift.cve.feeds import FeedError, snapshot_path
from firmsift.cve.store import Snapshot
from firmsift.reachability.stage import headline
from firmsift.schemas import (
    ConfigFinding,
    CveMatch,
    Job,
    Severity,
    TriageEvidence,
    TriageItem,
    Verdict,
)
from firmsift.store import findings as finding_store
from firmsift.store import jobs, verdicts

if TYPE_CHECKING:
    from firmsift.config import Settings
    from firmsift.store.db import Conn

# "present"/"reachable" mean the vulnerable code is in the image; always worth a note.
_PRESENT = frozenset({"present", "reachable"})
_SEV_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}


def collect(conn: Conn, job: Job, settings: Settings) -> list[TriageItem]:
    """Every hygiene finding plus the scoped kept CVEs, as ``TriageItem``s."""
    items = [_hygiene_item(f) for f in _findings(conn, job.id)]
    kept = _kept_cves(conn, job.id)
    verd = {(v.bom_ref, v.cve_id): v for v in verdicts.all_for_job(conn, job.id)}
    scoped = _scope(kept, verd, settings)
    descs = _descriptions(settings, scoped)
    items += [_cve_item(m, verd.get((m.bom_ref, m.cve_id)), descs.get(m.cve_id)) for m in scoped]
    return items


def _findings(conn: Conn, job_id: UUID) -> list[ConfigFinding]:
    _, rows = finding_store.for_job(conn, job_id, limit=10_000)
    return rows


def _kept_cves(conn: Conn, job_id: UUID) -> list[CveMatch]:
    _, rows = jobs.list_cves(conn, job_id, kept=True, limit=10_000)
    return rows


def _scope(
    kept: list[CveMatch], verd: dict[tuple[str, str], Verdict], settings: Settings
) -> list[CveMatch]:
    chosen = [
        m
        for m in kept
        if (m.verdict in _PRESENT)
        or (m.cvss_score is not None and m.cvss_score >= settings.triage_min_score)
    ]
    chosen.sort(key=lambda m: (_SEV_RANK[_cve_severity(m)], -(m.cvss_score or 0.0), m.cve_id))
    return chosen[: settings.triage_max_items]


def _descriptions(settings: Settings, matches: list[CveMatch]) -> dict[str, str]:
    ids = sorted({m.cve_id for m in matches})
    if not ids:
        return {}
    try:
        path = snapshot_path(settings.nvd_dir, matches[0].snapshot_id)
    except FeedError:
        return {}
    if not path.exists():
        return {}
    out: dict[str, str] = {}
    with Snapshot(path) as snap:
        for rec in snap.cves(ids):
            if rec.description:
                out[rec.id] = rec.description
    return out


def _cve_severity(m: CveMatch) -> Severity:
    s = (m.severity or "").lower()
    if s in ("critical", "high"):
        return "high"
    if s == "medium":
        return "medium"
    if s == "low":
        return "low"
    score = m.cvss_score or 0.0
    if score >= 7.0:
        return "high"
    return "medium" if score >= 4.0 else "low" if score > 0.0 else "info"


def _cve_item(m: CveMatch, v: Verdict | None, description: str | None) -> TriageItem:
    evidence = [
        # The component and its version come from the firmware (package DB / banner): untrusted.
        TriageEvidence(
            label="component",
            value=f"{m.component} {m.version}".strip(),
            source="sbom",
            untrusted=True,
        ),
        TriageEvidence(
            label="CVSS",
            value=f"{m.cvss_score:.1f} ({m.severity})" if m.cvss_score else (m.severity or "n/a"),
            source="nvd",
        ),
        TriageEvidence(label="version match", value=m.version_range or m.criteria, source="nvd"),
    ]
    if v is not None:
        why = headline(v)
        evidence.append(
            TriageEvidence(
                label="verdict",
                value=f"{v.verdict} ({v.fix_source})" + (f" — {why}" if why else ""),
                source="reachability",
            )
        )
    return TriageItem(
        kind="cve",
        id=m.cve_id,
        title=f"{m.component} {m.cve_id}",
        subject=m.component,
        severity=_cve_severity(m),
        confidence=v.confidence if v is not None else m.confidence,
        description=description,
        verdict=m.verdict,
        fix_source=v.fix_source if v is not None else None,
        cvss_score=m.cvss_score,
        evidence=evidence,
    )


def _hygiene_item(f: ConfigFinding) -> TriageItem:
    evidence = [
        # Masked by the Phase 7 scanner, but still firmware-derived: mark it untrusted so the
        # prompt renders it as data.
        TriageEvidence(
            label="file",
            value=f"{e.path}"
            + (f":{e.line}" if e.line is not None else (f"@{e.offset}" if e.offset else ""))
            + f" — {e.excerpt}",
            source="hygiene",
            untrusted=True,
        )
        for e in f.evidence
    ]
    return TriageItem(
        kind="hygiene",
        id=f"{f.rule_id}:{f.subject}",
        title=f.title,
        subject=f.subject,
        severity=f.severity,
        confidence=f.confidence,
        description=f.detail,
        verdict=None,
        fix_source=None,
        cvss_score=None,
        evidence=evidence,
    )
