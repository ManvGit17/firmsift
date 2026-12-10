"""The analysis stage: pick a job's ELF files, reuse cached analyses, analyse the rest.

Which files (``FIRMSIFT_ANALYZE``):

- ``matched`` (default): the ELF files of components with at least one ``exact`` or
  ``in_range`` CVE, which are the files the reachability filter will ask about;
- ``all``: every ELF file of the job;
- ``off``: none.

Files are de-duplicated by SHA-256 and looked up in ``binary_analyses`` under the current
analyser id; only the missing ones run. Kernel modules get FirmSift's ELF reader only
(symbols); executables and libraries also go through Ghidra, all in one container.
A failed or timed-out analysis is stored with that status, and the job still succeeds.
"""

from __future__ import annotations

import hashlib
import logging
import tempfile
import time
import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from firmsift.binary import analysis, ghidra
from firmsift.binary.raw import ScanFile
from firmsift.config import ANALYZE_MODES, Settings
from firmsift.schemas import (
    AnalysisStatus,
    BinaryAnalysis,
    Component,
    CveMatch,
    FileKind,
    Job,
    JobFile,
    MatchKind,
)
from firmsift.store import binaries
from firmsift.store.db import Conn
from firmsift.unpack import sandbox
from firmsift.unpack.sandbox import Mount
from firmsift.unpack.unblob import OUT, StageError, job_labels, volume_name

log = logging.getLogger("firmsift.binary")

# Bump when the host-side combination (analysis.py) changes what a stored result means.
HOST_VERSION = 1
GHIDRA_VERSION = "12.2"
USERLAND = (FileKind.BINARY, FileKind.LIBRARY)
ELF_KINDS = (*USERLAND, FileKind.KERNEL_MODULE)
EVIDENCE = (MatchKind.EXACT, MatchKind.IN_RANGE)


@dataclass(frozen=True)
class Target:
    sha256: str
    path: str  # relative to the extract root (job_files.path)
    kind: FileKind
    components: tuple[str, ...] = ()


def select_targets(
    files: Iterable[JobFile],
    components: Iterable[Component],
    matches: Iterable[CveMatch],
    mode: str,
) -> list[Target]:
    """The job's ELF files to analyse, one per distinct SHA-256 (first path wins)."""
    if mode not in ANALYZE_MODES:
        raise StageError("bad_config", f"FIRMSIFT_ANALYZE must be one of {ANALYZE_MODES}")
    if mode == "off":
        return []
    owners: dict[str, list[str]] = {}
    hit = {m.bom_ref for m in matches if m.match_kind in EVIDENCE}
    for c in components:
        for p in c.files:
            if mode == "all" or c.bom_ref in hit:
                owners.setdefault(p, []).append(c.name)
    chosen: dict[str, Target] = {}
    for f in sorted(files, key=lambda f: f.path):
        if f.kind not in ELF_KINDS or f.sha256 is None or f.sha256 in chosen:
            continue
        names = owners.get(f.rootfs_path or "", [])
        if mode == "matched" and not names:
            continue
        chosen[f.sha256] = Target(f.sha256, f.path, f.kind, tuple(sorted(set(names))))
    return list(chosen.values())


def _digest(*parts: bytes) -> str:
    h = hashlib.sha256()
    for p in parts:
        h.update(len(p).to_bytes(8, "big") + p)
    return h.hexdigest()[:16]


def image_id(image: str) -> str:
    found = sandbox.image_id(image)
    if found is None:
        raise StageError("ghidra_missing", f"{image} is not built; run `make build-ghidra`")
    return found


@dataclass(frozen=True)
class Analyzers:
    userland: str
    kernel_module: str

    def for_kind(self, kind: FileKind) -> str:
        return self.kernel_module if kind is FileKind.KERNEL_MODULE else self.userland


def analyzer_ids(settings: Settings, ghidra_image_id: str | None = None) -> Analyzers:
    """Ids that change whenever the code or tools behind a stored result change."""
    reader = ghidra.ELFSCAN_SRC.read_bytes()
    host = str(HOST_VERSION).encode()
    scripts = [p.read_bytes() for p in sorted(ghidra.SCRIPTS_SRC.glob("*.java"))]
    image = (ghidra_image_id or image_id(settings.ghidra_image)).encode()
    options = " ".join(ghidra.ghidra_options(settings)).encode()
    return Analyzers(
        userland=f"ghidra-{GHIDRA_VERSION}-{_digest(host, reader, *scripts, image, options)}",
        kernel_module=f"elfscan-{_digest(host, reader)}",
    )


@dataclass
class Outcome:
    analyses: list[BinaryAnalysis]
    summary: dict[str, Any] = field(default_factory=dict)


def analyze_uncached(
    mount: Mount,
    root: str,
    targets: Sequence[Target],
    settings: Settings,
    analyzers: Analyzers,
    labels: Mapping[str, str],
    run_id: str | None = None,
) -> Outcome:
    """Analyse ``targets`` (no cache, no database): the ELF reader, then one Ghidra run."""
    run_id = run_id or uuid.uuid4().hex[:12]
    started = time.monotonic()
    scans, scan_seconds = ghidra.scan(
        f"firmsift-elfscan-{run_id}", mount, root, [t.path for t in targets], settings, labels
    )
    out: list[BinaryAnalysis] = []
    for_ghidra: list[tuple[Target, ScanFile]] = []
    for t in targets:
        s = scans.get(t.path)
        if s is None or s.error or s.sha256 != t.sha256:
            why = "not read" if s is None else s.error or "file changed since the inventory"
            out.append(
                analysis.empty(
                    t.sha256,
                    analyzers.for_kind(t.kind),
                    AnalysisStatus.NOT_ELF,
                    "kernel_module" if t.kind is FileKind.KERNEL_MODULE else "userland",
                    None,
                    [f"ELF reader: {why}"],
                )
            )
        elif t.kind is FileKind.KERNEL_MODULE:
            out.append(analysis.module_analysis(t.sha256, analyzers.kernel_module, s))
        else:
            for_ghidra.append((t, s))

    summary: dict[str, Any] = {"elfscan_seconds": scan_seconds}
    if for_ghidra:
        with tempfile.TemporaryDirectory(prefix="firmsift-ghidra-") as tmp:
            run = ghidra.run_ghidra(
                f"firmsift-ghidra-{run_id}",
                mount,
                [f"{root}/{t.path}" for t, _ in for_ghidra],
                {
                    t.sha256: {"load_base": s.load_base, "code_pointers": list(s.code_pointers)}
                    for t, s in for_ghidra
                    if s.load_base is not None
                },
                Path(tmp),
                settings,
                labels,
            )
        per_file = round(run.result.seconds / len(for_ghidra), 2)
        for t, s in for_ghidra:
            program = run.programs.get(t.sha256)
            name = t.path.rsplit("/", 1)[-1]
            timed = [line for line in run.timed_out if name in line]
            if program is not None:
                limits = ["Ghidra's analysis timed out; results are partial"] if timed else []
                out.append(
                    analysis.userland_analysis(
                        t.sha256, analyzers.userland, s, program, per_file, limits
                    )
                )
            else:
                status = AnalysisStatus.TIMEOUT if run.result.timed_out else AnalysisStatus.FAILED
                why = ghidra.describe(run.result) if not run.result.ok else "no export output"
                out.append(
                    analysis.empty(
                        t.sha256, analyzers.userland, status, "userland", s, [f"Ghidra: {why}"]
                    )
                )
        summary.update(
            ghidra_seconds=run.result.seconds,
            ghidra_exit=ghidra.describe(run.result) if not run.result.ok else "ok",
            ghidra_peak_memory_bytes=run.peak_memory_bytes,
            ghidra_rejected_lines=len(run.rejected),
        )
    summary["seconds"] = round(time.monotonic() - started, 2)
    return Outcome(out, summary)


def analyze_files(
    conn: Conn,
    mount: Mount,
    root: str,
    targets: Sequence[Target],
    settings: Settings,
    labels: Mapping[str, str],
    run_id: str | None = None,
) -> dict[str, Any]:
    """Cached analysis of ``targets``: reuse stored results, analyse and store the rest."""
    analyzers = analyzer_ids(settings) if targets else Analyzers("", "")
    todo = [t for t in targets if binaries.get(conn, t.sha256, analyzers.for_kind(t.kind)) is None]
    summary: dict[str, Any] = {
        "selected": len(targets),
        "cached": len(targets) - len(todo),
        "analyzers": {"userland": analyzers.userland, "kernel_module": analyzers.kernel_module},
    }
    if todo:
        outcome = analyze_uncached(mount, root, todo, settings, analyzers, labels, run_id)
        for a in outcome.analyses:
            binaries.put(conn, a)
        summary.update(outcome.summary)
        statuses: dict[str, int] = {}
        for a in outcome.analyses:
            statuses[a.status] = statuses.get(a.status, 0) + 1
        summary["analysed"] = statuses
    return summary


def analyze_job(
    conn: Conn,
    job: Job,
    files: Iterable[JobFile],
    components: Iterable[Component],
    matches: Iterable[CveMatch],
    settings: Settings,
    mode: str | None = None,
) -> dict[str, Any]:
    mode = mode or settings.analyze_mode
    targets = select_targets(files, components, matches, mode)
    by_kind: dict[str, int] = {}
    for t in targets:
        by_kind[t.kind] = by_kind.get(t.kind, 0) + 1
    summary: dict[str, Any] = {"mode": mode, "targets": by_kind}
    if not targets:
        return summary | {"selected": 0}
    mount = Mount("volume", volume_name(job.id), OUT, readonly=True)
    summary.update(
        analyze_files(
            conn, mount, f"{OUT}/extract", targets, settings, job_labels(job.id), str(job.id)
        )
    )
    return summary
