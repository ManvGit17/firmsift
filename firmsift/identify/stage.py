"""The identify stage: run ``scan.py`` in the sandbox, then resolve and build the SBOM.

The scanner runs in the pinned unblob image (it ships Python), with the job volume mounted
read-only and the same isolation flags as every other firmware-touching container
(``firmsift.unpack.sandbox.docker_run_argv``). Its JSON is validated before use.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import UUID

from pydantic import ValidationError

from firmsift.config import Settings
from firmsift.identify.catalog import Catalog, default_catalog
from firmsift.identify.cyclonedx import SbomValidationError, build_bom
from firmsift.identify.resolve import resolve
from firmsift.schemas import Component, IdentifyOutput, Job, JobFile
from firmsift.unpack.sandbox import Mount, SandboxSpec, run_sandboxed
from firmsift.unpack.unblob import OUT, StageError, check_result, job_labels, volume_name

SCANNER_SRC = Path(__file__).with_name("scan.py")
SCANNER_DST = "/opt/firmsift/scan.py"


def identify_spec(job_id: UUID, settings: Settings) -> SandboxSpec:
    return SandboxSpec(
        image=settings.unblob_image,
        name=f"firmsift-identify-{job_id}",
        entrypoint="python3",
        command=["-I", SCANNER_DST, f"{OUT}/extract"],
        mounts=[
            Mount("volume", volume_name(job_id), OUT, readonly=True),
            Mount("bind", str(SCANNER_SRC), SCANNER_DST, readonly=True),
        ],
        labels=job_labels(job_id),
        memory="1g",
        cpus="1",
        pids_limit=32,
    )


def scan(job_id: UUID, settings: Settings) -> tuple[IdentifyOutput, float]:
    result = run_sandboxed(identify_spec(job_id, settings), settings.identify_timeout_s)
    check_result(result, "identify")
    try:
        return IdentifyOutput.model_validate(json.loads(result.stdout)), result.seconds
    except (ValueError, ValidationError) as exc:
        raise StageError("identify_error", f"scanner output did not validate: {exc}") from exc


@dataclass
class Identification:
    components: list[Component]
    sbom: dict[str, Any]
    summary: dict[str, Any]


def interpreters(files: list[JobFile]) -> set[str]:
    """ELF interpreters seen in the inventory (they tell musl, uClibc and glibc apart)."""
    found = set()
    for f in files:
        interp = (f.detail or {}).get("interpreter")
        if isinstance(interp, str) and interp:
            found.add(interp)
    return found


def build(
    job: Job,
    evidence: IdentifyOutput,
    files: list[JobFile],
    catalog: Catalog | None = None,
) -> Identification:
    """Pure host-side part: evidence + inventory -> components + validated SBOM."""
    resolution = resolve(evidence, interpreters(files), catalog or default_catalog())
    os_version = next(
        (c.version for c in resolution.components if c.type == "operating-system" and c.version),
        None,
    )
    try:
        sbom = build_bom(
            image_name=job.original_name or job.sha256,
            image_sha256=job.sha256,
            image_version=os_version,
            components=resolution.components,
            summary=resolution.summary,
        )
    except SbomValidationError as exc:
        raise StageError("sbom_invalid", str(exc)) from exc
    return Identification(resolution.components, sbom, resolution.summary)


def identify(job: Job, files: list[JobFile], settings: Settings) -> Identification:
    evidence, seconds = scan(job.id, settings)
    ident = build(job, evidence, files)
    ident.summary["seconds"] = seconds
    ident.summary["scanned"] = evidence.scanned.model_dump()
    return ident
