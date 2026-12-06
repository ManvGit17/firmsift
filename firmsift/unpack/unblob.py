"""The two sandboxed steps of a job: unblob extraction, then the walker over its output.

Both run in the pinned unblob image (it ships Python, so the walker needs no extra image).
The image file is bind-mounted read-only; the extracted tree exists only in the job's
Docker named volume. unblob exits 0 even when it recognises nothing, so success is decided
from the walker's result (was a root filesystem found?), not from unblob's exit code.
"""

from __future__ import annotations

import json
from pathlib import Path
from uuid import UUID

from pydantic import ValidationError

from firmsift.config import Settings
from firmsift.schemas import WalkOutput
from firmsift.unpack.sandbox import Mount, RunResult, SandboxSpec, run_sandboxed

WALKER_SRC = Path(__file__).with_name("walk.py")
WALKER_DST = "/opt/firmsift/walk.py"
OUT = "/data/output"
INPUT = "/data/input/image"

# unblob, then record the container cgroup's peak memory next to its report.
UNPACK_SCRIPT = (
    'unblob --log "$1/unblob.log" --report "$1/report.json" -p "$2" -e "$1/extract" "$3"; '
    'rc=$?; cat /sys/fs/cgroup/memory.peak > "$1/memory.peak" 2>/dev/null; exit $rc'
)


class StageError(Exception):
    """A sandboxed step failed. ``code`` is stored as the job's ``error_code``."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def volume_name(job_id: UUID) -> str:
    return f"firmsift-job-{job_id}"


def job_labels(job_id: UUID) -> dict[str, str]:
    return {"firmsift.job": str(job_id)}


def unpack_spec(job_id: UUID, image_path: Path, settings: Settings) -> SandboxSpec:
    workers = max(1, int(float(settings.sandbox_cpus)))
    return SandboxSpec(
        image=settings.unblob_image,
        name=f"firmsift-unpack-{job_id}",
        entrypoint="sh",
        # unblob defaults to one worker per host CPU; match the CPU limit to bound memory.
        command=["-c", UNPACK_SCRIPT, "unpack", OUT, str(workers), INPUT],
        mounts=[
            Mount("bind", str(image_path), INPUT, readonly=True),
            Mount("volume", volume_name(job_id), OUT, readonly=False),
        ],
        labels=job_labels(job_id),
        memory=settings.sandbox_memory,
        cpus=settings.sandbox_cpus,
    )


def walk_spec(job_id: UUID, settings: Settings) -> SandboxSpec:
    return SandboxSpec(
        image=settings.unblob_image,
        name=f"firmsift-walk-{job_id}",
        entrypoint="python3",
        command=[
            "-I",
            WALKER_DST,
            f"{OUT}/extract",
            "--unblob-report",
            f"{OUT}/report.json",
            "--memory-peak",
            f"{OUT}/memory.peak",
        ],
        mounts=[
            Mount("volume", volume_name(job_id), OUT, readonly=True),
            Mount("bind", str(WALKER_SRC), WALKER_DST, readonly=True),
        ],
        labels=job_labels(job_id),
        memory="1g",
        cpus="1",
        pids_limit=32,
    )


def check_result(result: RunResult, step: str) -> None:
    """Turn a sandboxed run's timeout, OOM or non-zero exit into a :class:`StageError`."""
    if result.timed_out:
        raise StageError(f"{step}_timeout", f"{step} exceeded its time limit ({result.seconds}s)")
    if result.oom_killed:
        raise StageError(f"{step}_oom", f"{step} exceeded its memory limit")
    if result.exit_code != 0:
        raise StageError(
            f"{step}_error",
            f"{step} exited with {result.exit_code}: {result.stderr_tail.strip()[-1000:]}",
        )


def unpack(job_id: UUID, image_path: Path, settings: Settings) -> RunResult:
    result = run_sandboxed(
        unpack_spec(job_id, image_path, settings), settings.unpack_timeout_s, capture_stdout=False
    )
    check_result(result, "unpack")
    return result


def walk(job_id: UUID, settings: Settings) -> tuple[WalkOutput, RunResult]:
    result = run_sandboxed(walk_spec(job_id, settings), settings.walk_timeout_s)
    check_result(result, "walk")
    try:
        return WalkOutput.model_validate(json.loads(result.stdout)), result
    except (ValueError, ValidationError) as exc:
        raise StageError("walk_error", f"walker output did not validate: {exc}") from exc
