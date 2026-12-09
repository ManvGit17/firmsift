"""Build and render a job's ``TriageReport`` (Phase 8, ADR 0011).

``build`` writes one grounded note per item (via ``writer``) and tallies severities.
``render_markdown`` turns the report into deterministic Markdown — no timestamps, stable
ordering — so two runs over the same inputs are byte-identical. CVEs and hygiene findings are
folded into one severity-ordered list.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from firmsift.schemas import TriageItem, TriageNote, TriageReport
from firmsift.triage import evidence, writer
from firmsift.triage.client import Client

_SEV_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}
_SEV_ORDER = ("high", "medium", "low", "info")


def build(
    job_id: UUID,
    image: str | None,
    items: list[TriageItem],
    mode: str,
    client: Client | None = None,
    provenance: dict[str, Any] | None = None,
) -> TriageReport:
    notes = [writer.write(evidence.packet(item), mode, client) for item in items]
    counts: dict[str, int] = {}
    for note in notes:
        counts[note.severity] = counts.get(note.severity, 0) + 1
    return TriageReport(
        job_id=job_id,
        image=image,
        counts=counts,
        notes=notes,
        writer="llm" if mode == "llm" else "template",
        provenance=provenance or {},
    )


def _ordered(notes: list[TriageNote]) -> list[TriageNote]:
    return sorted(notes, key=lambda n: (_SEV_RANK.get(n.severity, 9), n.kind, n.id))


def render_markdown(report: TriageReport) -> str:
    out: list[str] = ["# Triage report", ""]
    summary = ", ".join(f"{report.counts[s]} {s}" for s in _SEV_ORDER if report.counts.get(s))
    tail = f" ({summary})" if summary else ""
    out.append(f"- **Image:** {report.image or 'n/a'}")
    out.append(f"- **Findings triaged:** {len(report.notes)}{tail}")
    out.append(f"- **Writer:** {report.writer}")
    out.append("")
    current = None
    for note in _ordered(report.notes):
        if note.severity != current:
            current = note.severity
            out.append(f"## {note.severity.upper()}")
            out.append("")
        verdict = f" · verdict `{note.verdict}`" if note.verdict else ""
        out.append(f"### {note.id} — {note.subject}{verdict}")
        out.append(f"- **What it is:** {note.what_it_is}")
        out.append(f"- **Why it is kept:** {note.rationale}")
        out.append(f"- **Suggested action:** {note.suggested_action}")
        if note.cited:
            out.append("- **Evidence:**")
            out += [f"  - {c}" for c in note.cited]
        out.append("")
    if report.provenance:
        out.append("---")
        for key in sorted(report.provenance):
            out.append(f"- {key}: `{report.provenance[key]}`")
        out.append("")
    return "\n".join(out)
