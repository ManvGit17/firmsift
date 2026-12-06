"""The two sandboxed runs of the analysis stage: FirmSift's ELF reader, then Ghidra (ADR 0007).

Both use :func:`firmsift.unpack.sandbox.docker_run_argv`: no network, no capabilities,
read-only root, non-root, the firmware mounted read-only. Ghidra runs once per batch (one
JVM start), imports every file, and for each one runs ``FirmSiftSeed.java`` before its
auto-analysis and ``FirmSiftExport.java`` after it. Only lines starting with
``FIRMSIFT-JSON `` are parsed; Ghidra's own log never reaches the parser.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from pydantic import ValidationError

from firmsift.binary.raw import GhidraProgram, ScanFile, ScanOutput
from firmsift.config import Settings
from firmsift.unpack.sandbox import Mount, RunResult, SandboxSpec, run_sandboxed

HERE = Path(__file__).parent
ELFSCAN_SRC = HERE / "elfscan.py"
SCRIPTS_SRC = HERE / "scripts"
ELFSCAN_DST = "/opt/firmsift/elfscan.py"
SCRIPTS_DST = "/opt/firmsift/ghidra"
SEEDS_DST = "/opt/firmsift/seeds.json"
MARKER = "FIRMSIFT-JSON "
PEAK_MARKER = "FIRMSIFT-PEAK "
GHIDRA_CPUS = 2
# Run analyzeHeadless, then report the container's peak memory (cgroup v2) on stdout.
GHIDRA_WRAPPER = (
    '/opt/ghidra/support/analyzeHeadless "$@"; rc=$?; '
    'echo "FIRMSIFT-PEAK $(cat /sys/fs/cgroup/memory.peak 2>/dev/null)"; exit $rc'
)


class AnalysisError(Exception):
    """A sandboxed run produced nothing usable (the whole batch, not one file)."""


def elfscan_spec(
    name: str,
    mount: Mount,
    root: str,
    paths: Sequence[str],
    settings: Settings,
    labels: Mapping[str, str],
) -> SandboxSpec:
    return SandboxSpec(
        image=settings.unblob_image,
        name=name,
        entrypoint="python3",
        command=["-I", ELFSCAN_DST, root, *paths],
        mounts=[mount, Mount("bind", str(ELFSCAN_SRC), ELFSCAN_DST, readonly=True)],
        labels=labels,
        memory="1g",
        cpus="1",
        pids_limit=32,
    )


def scan(
    name: str,
    mount: Mount,
    root: str,
    paths: Sequence[str],
    settings: Settings,
    labels: Mapping[str, str],
) -> tuple[dict[str, ScanFile], float]:
    """Run the ELF reader on ``paths`` (relative to ``root``); results keyed by path."""
    if not paths:
        return {}, 0.0
    result = run_sandboxed(elfscan_spec(name, mount, root, paths, settings, labels), 600)
    if not result.ok:
        raise AnalysisError(f"ELF reader failed: {describe(result)}")
    try:
        output = ScanOutput.model_validate(json.loads(result.stdout))
    except (ValueError, ValidationError) as exc:
        raise AnalysisError(f"ELF reader output did not validate: {exc}") from exc
    return {f.path: f for f in output.files}, result.seconds


def describe(result: RunResult) -> str:
    if result.timed_out:
        return f"timed out after {result.seconds:.0f} s"
    if result.oom_killed:
        return "killed: out of memory"
    return f"exit code {result.exit_code}: {result.stderr_tail[-500:].strip()}"


def ghidra_options(settings: Settings) -> list[str]:
    """Options that change results; part of the analyser id."""
    return [
        "-analysisTimeoutPerFile",
        str(settings.analyze_file_timeout_s),
        "-max-cpu",
        str(GHIDRA_CPUS),
    ]


def ghidra_spec(
    name: str,
    mount: Mount,
    import_paths: Sequence[str],
    seeds_file: Path,
    settings: Settings,
    labels: Mapping[str, str],
) -> SandboxSpec:
    args = [
        "/tmp",  # noqa: S108 - the project lives in the container's tmpfs, deleted after
        "firmsift",
        "-import",
        *import_paths,
        "-scriptPath",
        SCRIPTS_DST,
        "-preScript",
        "FirmSiftSeed.java",
        SEEDS_DST,
        "-postScript",
        "FirmSiftExport.java",
        SEEDS_DST,
        "-deleteProject",
        *ghidra_options(settings),
    ]
    return SandboxSpec(
        image=settings.ghidra_image,
        name=name,
        entrypoint="sh",
        command=["-c", GHIDRA_WRAPPER, "sh", *args],
        mounts=[
            mount,
            Mount("bind", str(SCRIPTS_SRC), SCRIPTS_DST, readonly=True),
            Mount("bind", str(seeds_file), SEEDS_DST, readonly=True),
        ],
        labels=labels,
        env={"MAXMEM": settings.ghidra_heap},
        memory=settings.ghidra_memory,
        cpus=str(GHIDRA_CPUS),
        pids_limit=512,  # JVM threads
        tmpfs_size="768m",  # the throw-away Ghidra project
    )


@dataclass
class GhidraRun:
    programs: dict[str, GhidraProgram]  # by SHA-256 of the file
    rejected: list[str]  # marker lines that did not validate
    timed_out: list[str]  # Ghidra log lines saying a file's analysis timed out
    peak_memory_bytes: int | None
    result: RunResult


def parse(stdout: bytes) -> tuple[dict[str, GhidraProgram], list[str], list[str], int | None]:
    programs: dict[str, GhidraProgram] = {}
    rejected: list[str] = []
    timed_out: list[str] = []
    peak = None
    for raw in stdout.splitlines():
        line = raw.decode("utf-8", "replace")
        if line.startswith(MARKER):
            try:
                program = GhidraProgram.model_validate(json.loads(line[len(MARKER) :]))
            except (ValueError, ValidationError) as exc:
                rejected.append(str(exc)[:300])
                continue
            programs[program.sha256] = program
        elif line.startswith(PEAK_MARKER):
            value = line[len(PEAK_MARKER) :].strip()
            peak = int(value) if value.isdigit() else None
        elif "timed out" in line.lower() and "analysis" in line.lower():
            timed_out.append(line.strip()[:300])
    return programs, rejected, timed_out, peak


def run_ghidra(
    name: str,
    mount: Mount,
    import_paths: Sequence[str],
    seeds: Mapping[str, object],
    workdir: Path,
    settings: Settings,
    labels: Mapping[str, str],
) -> GhidraRun:
    """One Ghidra container over ``import_paths`` (container paths)."""
    seeds_file = workdir / "seeds.json"
    seeds_file.write_text(json.dumps(seeds, sort_keys=True))
    # The container runs as uid 1000, which may not be ours (CI runners use 1001).
    workdir.chmod(0o755)
    seeds_file.chmod(0o644)
    spec = ghidra_spec(name, mount, import_paths, seeds_file, settings, labels)
    result = run_sandboxed(spec, settings.analyze_timeout_s)
    programs, rejected, timed_out, peak = parse(result.stdout)
    return GhidraRun(programs, rejected, timed_out, peak, result)
