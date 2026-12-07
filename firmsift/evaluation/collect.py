"""Gather one corpus image's evaluation inputs from its finished job (ADR 0009).

Reads the job's stored components, matches and files; re-runs the reachability filter on
the kept volume (storing its verdicts, as ``firmsift filter`` does); runs Syft and Grype in
their pinned containers against the job's root filesystem; and loads the reference data
the truth labels and the EMBA-style baseline need. Everything that touches firmware bytes
runs in a sandboxed container with no network, as in every earlier phase.
"""

from __future__ import annotations

import hashlib
import json
import tempfile
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from firmsift.config import Settings
from firmsift.cve.feeds import resolve_snapshot
from firmsift.cve.store import Snapshot
from firmsift.evaluation.baselines import GrypeResult, parse_grype
from firmsift.reachability import refdata
from firmsift.reachability.stage import EVIDENCE, Filtering, filter_job, load_refdata
from firmsift.schemas import Component, CveMatch, FileKind, Job, JobFile, Verdict
from firmsift.store import binaries, jobs
from firmsift.store.db import Conn
from firmsift.unpack import sandbox
from firmsift.unpack.sandbox import Mount, SandboxSpec, run_sandboxed
from firmsift.unpack.unblob import OUT, StageError, job_labels, volume_name
from firmsift.unpack.worker import refilter

SYFT_IMAGE = "anchore/syft:v1.57.2"
GRYPE_IMAGE = "anchore/grype:v0.122.1"
GRYPE_DB_VOLUME = "firmsift-grype-db"
SCANNER_TIMEOUT_S = 900
KERNEL = ("linux", "linux-backports")


class EvalError(Exception):
    """An input the evaluation needs is missing; the message says how to make it."""


@dataclass
class ImageData:
    """One image's facts, as the truth labels, baselines and metrics read them."""

    job: Job
    components: list[Component]
    matches: list[CveMatch]
    files: list[JobFile]
    filtering: Filtering
    ablation: list[Verdict] = field(default_factory=list)
    grype: GrypeResult | None = None
    grype_error: str | None = None

    @property
    def verdicts(self) -> list[Verdict]:
        return self.filtering.verdicts

    @property
    def versions(self) -> dict[str, str]:
        return {c.name: c.version for c in self.components if c.version}

    def matched(self) -> dict[str, frozenset[str]]:
        """Component name → its version-matched CVEs (baseline 2)."""
        out: dict[str, set[str]] = {}
        for m in self.matches:
            if m.match_kind in EVIDENCE:
                out.setdefault(m.component, set()).add(m.cve_id)
        return {k: frozenset(v) for k, v in out.items()}

    def cve_components(self) -> dict[str, set[str]]:
        out: dict[str, set[str]] = {}
        for m in self.matches:
            if m.match_kind in EVIDENCE:
                out.setdefault(m.cve_id, set()).add(m.component)
        return out

    def image_modules(self) -> list[str]:
        return sorted(
            f.rootfs_path or f.path for f in self.files if f.kind is FileKind.KERNEL_MODULE
        )


def job_inputs(conn: Conn, job: Job) -> tuple[list[Component], list[CveMatch], list[JobFile]]:
    return (
        jobs.list_components(conn, job.id, limit=1_000_000).items,
        jobs.all_cves(conn, job.id),
        jobs.all_files(conn, job.id),
    )


def collect(conn: Conn, job: Job, settings: Settings, *, ablation: bool = True) -> ImageData:
    if not sandbox.volume_exists(volume_name(job.id)):
        raise EvalError(f"job {job.id}: its extracted tree is gone; run `make eval-data FRESH=1`")
    try:
        filtering = refilter(conn, job, settings)
    except StageError as exc:
        raise EvalError(f"job {job.id}: {exc.message}") from exc
    components, matches, files = job_inputs(conn, job)
    data = ImageData(job, components, matches, files, filtering)
    if ablation:
        data.ablation = filter_job(
            conn, job, files, components, matches, settings, ignore_dynamic_loading=True
        ).verdicts
        conn.commit()
    return data


# ---------------------------------------------------------------- Syft and Grype


def rootfs_dir(files: Sequence[JobFile]) -> str | None:
    """The extracted root filesystem with the most files (an image may have several)."""
    counts = Counter(f.rootfs for f in files if f.rootfs)
    if not counts:
        return None
    return counts.most_common(1)[0][0]


def syft_spec(job: Job, rootfs: str) -> SandboxSpec:
    return SandboxSpec(
        image=SYFT_IMAGE,
        name=f"firmsift-eval-syft-{job.id}",
        command=["scan", f"dir:{OUT}/extract/{rootfs}", "-o", "cyclonedx-json", "-q"],
        mounts=[Mount("volume", volume_name(job.id), OUT, readonly=True)],
        labels=job_labels(job.id),
        env={
            "SYFT_CHECK_FOR_APP_UPDATE": "false",
            "XDG_CACHE_HOME": "/tmp",  # noqa: S108 - container path
            "HOME": "/tmp",  # noqa: S108 - container path
        },
        memory="2g",
        cpus="2",
    )


def grype_spec(job: Job, sbom: Path) -> SandboxSpec:
    return SandboxSpec(
        image=GRYPE_IMAGE,
        name=f"firmsift-eval-grype-{job.id}",
        command=["sbom:/in/sbom.json", "-o", "json", "-q"],
        mounts=[
            Mount("bind", str(sbom), "/in/sbom.json", readonly=True),
            Mount("volume", GRYPE_DB_VOLUME, "/db", readonly=True),
        ],
        labels=job_labels(job.id),
        env={
            "GRYPE_DB_CACHE_DIR": "/db",
            "GRYPE_DB_AUTO_UPDATE": "false",
            "GRYPE_DB_VALIDATE_AGE": "false",
            "GRYPE_CHECK_FOR_APP_UPDATE": "false",
            "XDG_CACHE_HOME": "/tmp",  # noqa: S108 - container path
            "HOME": "/tmp",  # noqa: S108 - container path
        },
        memory="3g",
        cpus="2",
        # The DB volume was filled by Grype itself (Phase 0) as the image's non-root user,
        # mode 0700: read it as that user. Still non-root, read-only, no network.
        user="65532:65532",
    )


def run_grype(job: Job, files: Sequence[JobFile], cache_dir: Path) -> tuple[GrypeResult, Path]:
    """Syft → Grype on the job's root filesystem; raw outputs are cached by image hash."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    key = f"{job.sha256}-syft-1.57.2-grype-0.122.1"
    sbom_path = cache_dir / f"{key}.syft.cdx.json"
    out_path = cache_dir / f"{key}.grype.json"
    if out_path.is_file():
        return parse_grype(out_path.read_text(encoding="utf-8")), out_path
    rootfs = rootfs_dir(files)
    if rootfs is None:
        raise EvalError(f"job {job.id}: no root filesystem among its files")
    r = run_sandboxed(syft_spec(job, rootfs), SCANNER_TIMEOUT_S)
    if not r.ok:
        raise EvalError(f"syft failed (exit {r.exit_code}): {r.stderr_tail[-300:]}")
    sbom_path.write_bytes(r.stdout)
    with tempfile.TemporaryDirectory() as tmp:
        staged = Path(tmp) / "sbom.json"
        staged.write_bytes(r.stdout)
        staged.chmod(0o444)
        g = run_sandboxed(grype_spec(job, staged), SCANNER_TIMEOUT_S)
    if not g.ok:
        raise EvalError(f"grype failed (exit {g.exit_code}): {g.stderr_tail[-300:]}")
    out_path.write_bytes(g.stdout)
    return parse_grype(g.stdout.decode("utf-8")), out_path


# ------------------------------------------------------------- EMBA-style inputs


def descriptions(settings: Settings, snapshot_id: str, cves: Sequence[str]) -> dict[str, str]:
    path = resolve_snapshot(settings.nvd_dir, snapshot_id)
    if path is None:
        raise EvalError(f"NVD snapshot {snapshot_id} is missing: run `make nvd-sync`")
    with Snapshot(path) as snap:
        return {r.id: r.description or "" for r in snap.cves(sorted(set(cves)))}


def firmware_symbols(conn: Conn, data: ImageData) -> frozenset[str]:
    """EMBA S26's symbol set: the kernel's names plus every shipped module's symbols."""
    names: set[str] = set(data.filtering.facts.get("kernel_symbols") or [])
    for f in data.files:
        if f.kind is not FileKind.KERNEL_MODULE or not f.sha256:
            continue
        a = binaries.latest(conn, f.sha256)
        if a is None:
            continue
        names.update(a.exports)
        names.update(fn.name for fn in a.functions if fn.name)
    return frozenset(names)


def kernel_refdata(settings: Settings, data: ImageData) -> dict[str, Any] | None:
    """The OpenWrt index and linux tree index the filter used for this job."""
    want = refdata.want_for_job(data.components, data.matches)
    ref = load_refdata(settings.refdata_dir, want, kernel=True)
    if ref.owrt is None or ref.linux_tree is None:
        return None
    return {
        "owrt": ref.owrt,
        "linux_tree": ref.linux_tree,
        "backports_tree": ref.backports_tree,
        "vulns": ref.vulns,
    }


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def dump(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(data, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8"
    )
