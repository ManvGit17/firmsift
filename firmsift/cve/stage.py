"""The matching stage: components + the NVD snapshot -> CVE matches; and the baseline files.

With no snapshot (``make nvd-sync`` never run) matching is skipped and said so: the job
still succeeds, with a warning, as in earlier phases' "zero components is not a failure".
"""

from __future__ import annotations

import csv
import json
import sqlite3
import subprocess
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from firmsift import __version__
from firmsift.config import Settings
from firmsift.cve.feeds import FeedError, resolve_snapshot
from firmsift.cve.match import match_components, summarise, targets
from firmsift.cve.store import Snapshot
from firmsift.schemas import Component, CveMatch
from firmsift.unpack.unblob import StageError

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SKIPPED_REASON = "no NVD snapshot; run `make nvd-sync`"
CSV_FIELDS = (
    "component",
    "version",
    "cve",
    "match_kind",
    "platform_assumed",
    "cvss_score",
    "severity",
    "cvss_version",
    "criteria",
    "version_range",
    "published",
    "bom_ref",
)


@dataclass
class Matching:
    matches: list[CveMatch]
    summary: dict[str, Any]
    snapshot: dict[str, Any] | None  # id, created, feeds; None when skipped


def match_stage(
    components: Sequence[Component], settings: Settings, snapshot_id: str | None = None
) -> Matching:
    try:
        path = resolve_snapshot(settings.nvd_dir, snapshot_id)
    except FeedError as exc:
        raise StageError("snapshot_missing", str(exc)) from None
    if path is None:
        return Matching([], {"status": "skipped", "reason": SKIPPED_REASON}, None)
    started = time.monotonic()
    try:
        with Snapshot(path) as snap:
            matches = match_components(components, snap)
            summary = summarise(matches, snap, len(targets(components)))
            info = {"id": snap.info.id, "created": snap.info.created, "feeds": snap.info.feeds}
    except (sqlite3.Error, ValueError) as exc:
        raise StageError("match_error", f"NVD snapshot {path.name} unreadable: {exc}") from exc
    summary["seconds"] = round(time.monotonic() - started, 2)
    return Matching(matches, summary, info)


def _git(*args: str) -> str | None:
    try:
        out = subprocess.run(  # noqa: S603 - fixed argv
            ["git", "-C", str(REPO_ROOT), *args],  # noqa: S607 - git from PATH
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout.strip()


def baseline_rows(matches: Sequence[CveMatch]) -> list[dict[str, str]]:
    rows = [
        {
            "component": m.component,
            "version": m.version or "",
            "cve": m.cve_id,
            "match_kind": m.match_kind.value,
            "platform_assumed": "true" if m.platform_assumed else "false",
            "cvss_score": "" if m.cvss_score is None else f"{m.cvss_score:.1f}",
            "severity": m.severity or "",
            "cvss_version": m.cvss_version or "",
            "criteria": m.criteria,
            "version_range": m.version_range,
            "published": (m.published or "")[:10],
            "bom_ref": m.bom_ref,
        }
        for m in matches
    ]
    return sorted(rows, key=lambda r: (r["component"], r["bom_ref"], r["cve"]))


def write_baseline(
    out: Path,
    matching: Matching,
    *,
    image_sha256: str,
    image_name: str | None,
) -> Path:
    """Write ``out`` (CSV) and ``out.meta.json``; both are byte-identical for the same inputs."""
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(baseline_rows(matching.matches))
    summary = {k: v for k, v in matching.summary.items() if k != "seconds"}
    commit = _git("rev-parse", "HEAD")
    dirty = _git("status", "--porcelain", "--untracked-files=no")
    meta = {
        "what": "FirmSift pre-filter CVE baseline: every CVE whose NVD configuration matches an "
        "identified component, before any reachability filtering (ADR 0006).",
        "image": {"sha256": image_sha256, "name": image_name},
        "nvd_snapshot": matching.snapshot,
        "firmsift": {"version": __version__, "commit": commit, "dirty": bool(dirty)},
        "summary": summary,
    }
    meta_path = out.with_name(out.name + ".meta.json")
    meta_path.write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return meta_path
