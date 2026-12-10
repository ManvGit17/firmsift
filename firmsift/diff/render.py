"""Render a ``ReleaseDiff`` as deterministic Markdown (Phase 9, ADR 0012).

For the CLI and the docs. No timestamps; the entries are already severity/kind/id ordered, so
two renders of the same diff are byte-identical. The console renders the same data from JSON.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from firmsift.schemas import DiffEntry, ReleaseDiff


def render_markdown(diff: ReleaseDiff) -> str:
    base = _image(diff.base_image, diff.base_release)
    target = _image(diff.target_image, diff.target_release)
    c = diff.counts
    lines = [
        "# Release diff",
        "",
        f"- **Base:** {base}",
        f"- **Target:** {target}",
        f"- **CVEs:** {c['fixed']} fixed, {c['introduced']} introduced, "
        f"{c['still_open']} still open",
        f"- **Hygiene:** {c['added']} added, {c['removed']} removed, {c['unchanged']} unchanged",
    ]
    for state, heading in (
        ("introduced", "Introduced (new in target)"),
        ("fixed", "Fixed (gone in target)"),
        ("still_open", "Still open (in both)"),
        ("added", "Hygiene added"),
        ("removed", "Hygiene removed"),
    ):
        rows = [e for e in diff.entries if e.state == state]
        if not rows:
            continue
        lines += ["", f"## {heading}"]
        lines += [_row(e) for e in rows]
    return "\n".join(lines) + "\n"


def _image(name: str | None, release: str | None) -> str:
    label = name or "unknown"
    return f"{label} (OpenWrt {release})" if release else label


def _row(e: DiffEntry) -> str:
    if e.kind == "cve":
        bits = [f"**{e.id}** — {e.subject}"]
        if e.cvss_score is not None:
            bits.append(f"{e.cvss_score:.1f}")
        verdict = _verdict(e)
        if verdict:
            bits.append(verdict)
        return "- " + " · ".join(bits)
    return f"- **{e.id}** — {e.title} ({e.severity})"


def _verdict(e: DiffEntry) -> str:
    if e.state == "still_open" and e.base_verdict and e.target_verdict:
        if e.base_verdict != e.target_verdict:
            return f"{e.base_verdict} → {e.target_verdict}"
        return str(e.target_verdict)
    one = e.target_verdict or e.base_verdict
    return str(one) if one else ""
