"""The config/hygiene stage (Phase 7, ADR 0010): run the sandboxed scanner, apply the rules.

Like the identify stage, the scanner runs in the pinned unblob image with the job volume
mounted read-only and the standard isolation flags. Its two files (``scan.py`` and
``pwhash.py``) are bind-mounted into one directory and run as a plain script, so the sandbox
needs no installed package. Password wordlists, if present on disk, are bind-mounted
read-only; the scanner tests shadow hashes against them inside the sandbox and returns only
which list and line matched.

Nothing here fails a job: a missing scanner, a validation error or a bad exit leaves the job
with no findings and a warning (the worker treats it like the other post-unpack stages).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import UUID

from pydantic import ValidationError

from firmsift.config import Settings
from firmsift.config_checks import rules
from firmsift.schemas import Component, ConfigFinding, HygieneOutput, Job, JobFile
from firmsift.unpack.sandbox import Mount, SandboxSpec, run_sandboxed
from firmsift.unpack.unblob import OUT, StageError, check_result, job_labels, volume_name

_HERE = Path(__file__).parent
SCAN_SRC = _HERE / "scan.py"
PWHASH_SRC = _HERE / "pwhash.py"
SCAN_DIR = "/opt/firmsift-cc"
WL_DIR = "/opt/firmsift-wordlists"


@dataclass
class Checking:
    findings: list[ConfigFinding]
    summary: dict[str, Any]


def checks_spec(job_id: UUID, settings: Settings, wordlists: list[Path]) -> SandboxSpec:
    mounts = [
        Mount("volume", volume_name(job_id), OUT, readonly=True),
        Mount("bind", str(SCAN_SRC), f"{SCAN_DIR}/scan.py", readonly=True),
        Mount("bind", str(PWHASH_SRC), f"{SCAN_DIR}/pwhash.py", readonly=True),
    ]
    command = ["-I", f"{SCAN_DIR}/scan.py", f"{OUT}/extract"]
    for wl in wordlists:
        dst = f"{WL_DIR}/{wl.name}"
        mounts.append(Mount("bind", str(wl), dst, readonly=True))
        command += ["--wordlist", dst]
    return SandboxSpec(
        image=settings.unblob_image,
        name=f"firmsift-checks-{job_id}",
        entrypoint="python3",
        command=command,
        mounts=mounts,
        labels=job_labels(job_id),
        memory="512m",
        cpus="1",
        pids_limit=32,
    )


def scan(job_id: UUID, settings: Settings) -> tuple[HygieneOutput, list[str], float]:
    wordlists = [p for p in settings.wordlist_paths if p.is_file()]
    spec = checks_spec(job_id, settings, wordlists)
    result = run_sandboxed(spec, settings.config_checks_timeout_s)
    check_result(result, "config-checks")
    try:
        output = HygieneOutput.model_validate(json.loads(result.stdout))
    except (ValueError, ValidationError) as exc:
        raise StageError("config_checks_error", f"scanner output did not validate: {exc}") from exc
    return output, [p.name for p in wordlists], result.seconds


def run_checks(
    job: Job, files: list[JobFile], components: list[Component], settings: Settings
) -> Checking:
    output, wordlists, seconds = scan(job.id, settings)
    findings, inventory = rules.evaluate(output, files, components)
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    summary = {
        "mode": settings.config_checks_mode,
        "rules_version": rules.RULES_VERSION,
        "seconds": seconds,
        "wordlists": wordlists,
        "roots": len(output.roots),
        "findings": len(findings),
        "by_severity": counts,
        "services_enabled": len(inventory),
        "service_inventory": inventory,
    }
    return Checking(findings, summary)
