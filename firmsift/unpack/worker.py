"""The job worker: claim -> (fetch) -> unpack -> walk -> identify -> match -> analyze -> filter
-> store.

One job at a time (memory budget, ADR 0001). Every failure ends the job as ``failed`` with
an ``error_code`` and a message; the loop itself never dies because of a bad image.
"""

from __future__ import annotations

import logging
import time
from typing import Any

from firmsift.binary.ghidra import AnalysisError
from firmsift.binary.stage import analyze_job
from firmsift.config import Settings
from firmsift.config_checks.stage import Checking, run_checks
from firmsift.cve.stage import Matching, match_stage
from firmsift.identify.stage import Identification, identify
from firmsift.intake.fetch import fetch_url
from firmsift.intake.store import IntakeError, store_path
from firmsift.reachability.stage import Filtering, run_filter
from firmsift.schemas import Component, CveMatch, Job, JobFile, JobSource, JobStatus
from firmsift.store import jobs
from firmsift.store.db import Conn, connect
from firmsift.unpack import sandbox
from firmsift.unpack.unblob import StageError, job_labels, unpack, volume_name, walk

log = logging.getLogger("firmsift.worker")


def _describe_unblob(unblob: dict[str, Any] | None) -> str:
    if not unblob or "tasks" not in unblob:
        return "unblob produced no usable report"
    chunks = sum(unblob.get("chunks", {}).values())
    return (
        f"unblob identified {chunks} chunk(s) "
        f"({', '.join(sorted(unblob.get('chunks', {}))) or 'none'}), "
        f"{unblob.get('unknown_chunks', 0)} unknown chunk(s) "
        f"({unblob.get('unknown_bytes', 0)} bytes), "
        f"problems: {unblob.get('problem_counts') or 'none'}"
    )


def process_job(conn: Conn, job: Job, settings: Settings) -> JobStatus:
    """Run one claimed job to a final state and return it."""
    volume = volume_name(job.id)
    summary: dict[str, Any] = {
        "image": {"sha256": job.sha256, "size": job.size},
        "sandbox": {
            "image": settings.unblob_image,
            "memory": settings.sandbox_memory,
            "cpus": settings.sandbox_cpus,
            "network": "none",
        },
    }
    try:
        if job.source is JobSource.URL:
            if job.url is None:
                raise StageError("internal_error", "url job without a URL")
            try:
                stored = fetch_url(
                    job.url,
                    job.sha256,
                    store_dir=settings.store_dir,
                    max_bytes=settings.max_image_bytes,
                    allowed_hosts=settings.url_hosts,
                )
            except IntakeError as exc:
                code = "hash_mismatch" if exc.status == 422 else "fetch_failed"
                raise StageError(code, exc.message) from None
            summary["image"]["size"] = stored.size
            image_path = stored.path
        else:
            image_path = store_path(settings.store_dir, job.sha256)
        if not image_path.is_file():
            raise StageError("image_missing", f"stored image {job.sha256} is missing")

        jobs.set_status(conn, job.id, JobStatus.UNPACKING, volume=volume)
        sandbox.volume_create(volume, job_labels(job.id))
        unpacked = unpack(job.id, image_path, settings)
        summary["unpack_seconds"] = unpacked.seconds

        jobs.set_status(conn, job.id, JobStatus.WALKING)
        result, walked = walk(job.id, settings)
        summary.update(
            walk_seconds=walked.seconds,
            memory_peak_bytes=result.memory_peak_bytes,
            unblob=result.unblob,
            rootfs=result.rootfs,
            counts=result.counts,
            files=len(result.files),
            dirs=result.dirs,
            skipped_special=result.skipped_special,
            truncated=result.truncated,
        )
        warnings = []
        if result.truncated:
            warnings.append("inventory truncated at the walker's entry limit")
        if result.unblob and result.unblob.get("problem_counts"):
            warnings.append(f"unblob reported problems: {result.unblob['problem_counts']}")
        summary["warnings"] = warnings

        if not result.rootfs:
            raise StageError(
                "no_rootfs",
                f"no root filesystem found in the image; {_describe_unblob(result.unblob)}; "
                f"{len(result.files)} file(s) extracted",
            )

        ident, matching = _identify_and_match(conn, job, result.files, settings, summary)
        summary["analysis"] = _analyze(
            conn, job, result.files, ident.components, matching.matches, settings, summary
        )
        filtering = _filter(
            conn, job, result.files, ident.components, matching.matches, settings, summary
        )
        checking = _checks(conn, job, result.files, ident.components, settings, summary)
        jobs.finish_ok(
            conn,
            job.id,
            summary,
            result.files,
            ident.components,
            ident.sbom,
            matching.matches,
            filtering.verdicts,
            checking.findings,
        )
        return JobStatus.SUCCEEDED
    except StageError as exc:
        log.info("job %s failed: %s %s", job.id, exc.code, exc.message)
        jobs.finish_failed(conn, job.id, exc.code, exc.message, summary)
    except Exception as exc:
        log.exception("job %s: internal error", job.id)
        jobs.finish_failed(conn, job.id, "internal_error", f"{type(exc).__name__}: {exc}", summary)
    # The extracted tree of a failed job is not needed; free the space.
    sandbox.volume_remove(volume)
    return JobStatus.FAILED


def _identify_and_match(
    conn: Conn, job: Job, files: list[JobFile], settings: Settings, summary: dict[str, Any]
) -> tuple[Identification, Matching]:
    jobs.set_status(conn, job.id, JobStatus.IDENTIFYING)
    ident = identify(job, files, settings)
    summary["identify"] = ident.summary
    if gaps := ident.summary.get("coverage_gaps"):
        summary["warnings"].append(f"identification coverage gaps: {len(gaps)}")

    jobs.set_status(conn, job.id, JobStatus.MATCHING)
    matching = match_stage(ident.components, settings)
    summary["cve"] = matching.summary
    if matching.snapshot is None:
        summary["warnings"].append(f"CVE matching skipped: {matching.summary['reason']}")
    return ident, matching


def _analyze(
    conn: Conn,
    job: Job,
    files: list[JobFile],
    components: list[Component],
    matches: list[CveMatch],
    settings: Settings,
    summary: dict[str, Any],
) -> dict[str, Any]:
    """Binary analysis (ADR 0007). It never fails the job: problems become warnings."""
    if settings.analyze_mode == "off":
        return {"mode": "off"}
    jobs.set_status(conn, job.id, JobStatus.ANALYZING)
    try:
        result = analyze_job(conn, job, files, components, matches, settings)
    except (StageError, AnalysisError) as exc:
        summary["warnings"].append(f"binary analysis skipped: {exc}")
        return {"mode": settings.analyze_mode, "error": str(exc)}
    except Exception as exc:
        log.exception("job %s: binary analysis failed", job.id)
        conn.rollback()
        summary["warnings"].append(f"binary analysis failed: {type(exc).__name__}: {exc}")
        return {"mode": settings.analyze_mode, "error": f"{type(exc).__name__}: {exc}"}
    failed = {k: v for k, v in result.get("analysed", {}).items() if k != "ok"}
    if failed:
        summary["warnings"].append(f"binary analysis incomplete: {failed}")
    return result


def _filter(
    conn: Conn,
    job: Job,
    files: list[JobFile],
    components: list[Component],
    matches: list[CveMatch],
    settings: Settings,
    summary: dict[str, Any],
) -> Filtering:
    """The reachability filter (ADR 0008). It never fails the job: problems become warnings."""
    if settings.filter_mode == "off":
        summary["filter"] = {"mode": "off"}
        return Filtering([], summary["filter"])
    jobs.set_status(conn, job.id, JobStatus.FILTERING)
    filtering = run_filter(conn, job, files, components, matches, settings)
    summary["filter"] = filtering.summary
    if filtering.summary.get("limits"):
        summary["warnings"].append(f"filter limits: {len(filtering.summary['limits'])}")
    return filtering


def _checks(
    conn: Conn,
    job: Job,
    files: list[JobFile],
    components: list[Component],
    settings: Settings,
    summary: dict[str, Any],
) -> Checking:
    """The config/hygiene checks (ADR 0010). It never fails the job: problems become warnings."""
    if settings.config_checks_mode == "off":
        summary["config"] = {"mode": "off"}
        return Checking([], summary["config"])
    jobs.set_status(conn, job.id, JobStatus.CHECKING)
    try:
        checking = run_checks(job, files, components, settings)
    except StageError as exc:
        summary["config"] = {"mode": settings.config_checks_mode, "error": str(exc)}
        summary["warnings"].append(f"config checks skipped: {exc}")
        return Checking([], summary["config"])
    summary["config"] = checking.summary
    return checking


def recheck(conn: Conn, job: Job, settings: Settings) -> Checking:
    """Re-run the config/hygiene checks on a succeeded job's kept volume; store the findings."""
    from firmsift.store import findings  # noqa: PLC0415

    if job.status is not JobStatus.SUCCEEDED:
        raise StageError("not_succeeded", f"job {job.id} is {job.status}, not succeeded")
    if not sandbox.volume_exists(volume_name(job.id)):
        raise StageError("volume_missing", f"the extracted tree of job {job.id} was removed")
    checking = run_checks(
        job,
        jobs.all_files(conn, job.id),
        jobs.list_components(conn, job.id, limit=1_000_000).items,
        settings,
    )
    findings.replace(conn, job.id, checking.findings, checking.summary)
    return checking


def refilter(conn: Conn, job: Job, settings: Settings) -> Filtering:
    """Re-run the reachability filter on a succeeded job's kept volume; store the verdicts."""
    from firmsift.store import verdicts  # noqa: PLC0415

    if job.status is not JobStatus.SUCCEEDED:
        raise StageError("not_succeeded", f"job {job.id} is {job.status}, not succeeded")
    if not sandbox.volume_exists(volume_name(job.id)):
        raise StageError("volume_missing", f"the extracted tree of job {job.id} was removed")
    filtering = run_filter(
        conn,
        job,
        jobs.all_files(conn, job.id),
        jobs.list_components(conn, job.id, limit=1_000_000).items,
        jobs.all_cves(conn, job.id),
        settings,
    )
    verdicts.replace(conn, job.id, filtering.verdicts, filtering.summary)
    return filtering


def analyze(conn: Conn, job: Job, settings: Settings, mode: str | None = None) -> dict[str, Any]:
    """Run (or complete from cache) the binary analysis of a succeeded job's kept volume."""
    if job.status is not JobStatus.SUCCEEDED:
        raise StageError("not_succeeded", f"job {job.id} is {job.status}, not succeeded")
    if not sandbox.volume_exists(volume_name(job.id)):
        raise StageError("volume_missing", f"the extracted tree of job {job.id} was removed")
    result = analyze_job(
        conn,
        job,
        jobs.all_files(conn, job.id),
        jobs.list_components(conn, job.id, limit=1_000_000).items,
        jobs.all_cves(conn, job.id),
        settings,
        mode,
    )
    jobs.set_analysis_summary(conn, job.id, result)
    return result


def reidentify(conn: Conn, job: Job, settings: Settings) -> dict[str, Any]:
    """Re-run the identify stage on a succeeded job's kept volume, then re-match its CVEs.

    Raises :class:`StageError` (the stored components and SBOM are then left as they were).
    """
    if job.status is not JobStatus.SUCCEEDED:
        raise StageError("not_succeeded", f"job {job.id} is {job.status}, not succeeded")
    if not sandbox.volume_exists(volume_name(job.id)):
        raise StageError("volume_missing", f"the extracted tree of job {job.id} was removed")
    ident = identify(job, jobs.all_files(conn, job.id), settings)
    matching = match_stage(ident.components, settings)
    jobs.replace_identification(
        conn,
        job.id,
        ident.components,
        ident.sbom,
        ident.summary,
        matching.matches,
        matching.summary,
    )
    return ident.summary


def rematch(conn: Conn, job: Job, settings: Settings, snapshot_id: str | None = None) -> Matching:
    """Re-run only CVE matching for a succeeded job (current or named NVD snapshot).

    Needs no extracted tree: the components are in Postgres.
    """
    if job.status is not JobStatus.SUCCEEDED:
        raise StageError("not_succeeded", f"job {job.id} is {job.status}, not succeeded")
    components = jobs.list_components(conn, job.id, limit=1_000_000).items
    matching = match_stage(components, settings, snapshot_id)
    if matching.snapshot is None:
        raise StageError("snapshot_missing", matching.summary["reason"])
    jobs.replace_matches(conn, job.id, matching.matches, matching.summary)
    return matching


def run_once(conn: Conn, settings: Settings) -> JobStatus | None:
    job = jobs.claim_next(conn)
    if job is None:
        return None
    log.info("job %s claimed (%s, sha256 %s)", job.id, job.source, job.sha256)
    status = process_job(conn, job, settings)
    log.info("job %s %s", job.id, status)
    return status


def run_worker(settings: Settings, *, once: bool = False, poll_s: float = 2.0) -> int:
    with connect(settings.database_url) as conn:
        if abandoned := jobs.fail_abandoned(conn):
            log.warning("marked %d abandoned job(s) as failed", abandoned)
        while True:
            status = run_once(conn, settings)
            if once:
                return 0
            if status is None:
                time.sleep(poll_s)
