"""FastAPI intake: submit an image, track its job, read its inventory, components, SBOM, CVEs.

This is the API n8n calls (Phase 10). It binds to 127.0.0.1 and has no authentication
yet (ADR 0004). It never touches image content beyond streaming and hashing it; unpacking
happens in the worker's sandbox.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Iterator
from typing import Annotated, cast
from uuid import UUID

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from firmsift import __version__
from firmsift.config import MIB, Settings
from firmsift.identify.cyclonedx import MEDIA_TYPE
from firmsift.intake.fetch import validate_url
from firmsift.intake.store import IntakeError, put_stream
from firmsift.schemas import (
    BinaryAnalysis,
    BinaryPage,
    ComponentPage,
    CvePage,
    FileKind,
    FilePage,
    FindingPage,
    Job,
    JobSource,
    JobStatus,
    MatchKind,
    ReleaseDiff,
    Review,
    ReviewCreate,
    ReviewPage,
    Severity,
    TriageReport,
    VerdictKind,
)
from firmsift.store import binaries, findings, jobs, reviews
from firmsift.store.db import Conn, connect
from firmsift.streams import is_sha256

ConnFactory = Callable[[], Conn]


def get_settings(request: Request) -> Settings:
    return cast(Settings, request.app.state.settings)


def get_conn(request: Request) -> Iterator[Conn]:
    factory = cast(ConnFactory, request.app.state.conn_factory)
    conn = factory()
    try:
        yield conn
    finally:
        conn.close()


DbConn = Annotated[Conn, Depends(get_conn)]
AppSettings = Annotated[Settings, Depends(get_settings)]


async def _intake_error(_: Request, exc: Exception) -> Response:
    err = cast(IntakeError, exc)
    return JSONResponse(status_code=err.status, content={"detail": err.message})


def create_app(
    settings: Settings | None = None, conn_factory: ConnFactory | None = None
) -> FastAPI:
    settings = settings or Settings()
    app = FastAPI(
        title="FirmSift intake",
        version=__version__,
        summary="Submit firmware images for sandboxed unpacking and inventory.",
    )
    app.state.settings = settings
    app.state.conn_factory = conn_factory or (lambda: connect(settings.database_url))
    app.add_exception_handler(IntakeError, _intake_error)

    @app.middleware("http")
    async def reject_oversized(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        # Refuse before the body is read when the declared size is already too large.
        # A body without Content-Length is still capped while it is copied (put_stream).
        declared = request.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > settings.max_image_bytes + MIB:
            return JSONResponse(
                status_code=413,
                content={"detail": f"image exceeds the {settings.max_image_bytes}-byte limit"},
            )
        return await call_next(request)

    app.get("/healthz")(healthz)
    app.post("/jobs", status_code=201)(submit)
    app.get("/jobs")(list_jobs)
    app.get("/jobs/{job_id}")(get_job)
    app.get("/jobs/{job_id}/files")(list_files)
    app.get("/jobs/{job_id}/components")(list_components)
    app.get(
        "/jobs/{job_id}/sbom",
        response_class=JSONResponse,
        responses={200: {"content": {MEDIA_TYPE: {}}, "description": "CycloneDX 1.6 JSON"}},
    )(get_sbom)
    app.get("/jobs/{job_id}/cves")(list_cves)
    app.get("/jobs/{job_id}/binaries")(list_binaries)
    app.get("/jobs/{job_id}/findings")(list_findings)
    app.get("/jobs/{job_id}/triage")(get_triage)
    app.post("/jobs/{job_id}/reviews", status_code=201)(record_review)
    app.get("/jobs/{job_id}/reviews")(list_reviews)
    app.get("/diff")(get_diff)
    app.get("/binaries/{sha256}")(get_binary)
    # The built console, when present, under /ui. The API runs normally without it.
    if settings.console_dir.is_dir():
        app.mount("/ui", StaticFiles(directory=settings.console_dir, html=True), name="console")
    return app


def healthz(conn: DbConn) -> dict[str, str]:
    conn.execute("SELECT 1")
    return {"status": "ok"}


def submit(
    *,
    conn: DbConn,
    settings: AppSettings,
    file: Annotated[UploadFile | None, File(description="the firmware image")] = None,
    url: Annotated[str | None, Form(description="https URL to fetch instead")] = None,
    sha256: Annotated[str | None, Form(description="expected SHA-256; required with url")] = None,
) -> Job:
    """Submit an image by upload (multipart ``file``) or by ``url`` + ``sha256``.

    The job is queued; poll ``GET /jobs/{id}`` until it is ``succeeded`` or ``failed``.
    """
    if (file is None) == (url is None):
        raise IntakeError(400, "give exactly one of 'file' or 'url'")
    expected = sha256.strip().lower() if sha256 else None
    if expected is not None and not is_sha256(expected):
        raise IntakeError(400, "sha256 must be 64 hex characters")

    if url is not None:
        if expected is None:
            raise IntakeError(400, "'sha256' is required with 'url'")
        validate_url(url, settings.url_hosts)
        return jobs.create_job(conn, source=JobSource.URL, sha256=expected, size=None, url=url)

    if file is None:  # unreachable: checked above; narrows the type
        raise IntakeError(400, "no file")
    stored = put_stream(file.file, settings.store_dir, settings.max_image_bytes, expected)
    return jobs.create_job(
        conn,
        source=JobSource.UPLOAD,
        sha256=stored.sha256,
        size=stored.size,
        original_name=file.filename or None,
    )


def list_jobs(*, conn: DbConn, limit: Annotated[int, Query(ge=1, le=500)] = 50) -> list[Job]:
    return jobs.list_jobs(conn, limit)


def get_job(*, conn: DbConn, job_id: UUID) -> Job:
    job = jobs.get_job(conn, job_id)
    if job is None:
        raise HTTPException(404, "job not found")
    return job


def list_files(
    *,
    conn: DbConn,
    job_id: UUID,
    kind: FileKind | None = None,
    rootfs_only: bool = False,
    limit: Annotated[int, Query(ge=1, le=5000)] = 500,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> FilePage:
    """The inventory of a finished job, optionally filtered by kind or to root filesystems."""
    if jobs.get_job(conn, job_id) is None:
        raise HTTPException(404, "job not found")
    return jobs.list_files(
        conn, job_id, kind=kind, rootfs_only=rootfs_only, limit=limit, offset=offset
    )


def list_components(
    *,
    conn: DbConn,
    job_id: UUID,
    with_cpe: bool | None = None,
    limit: Annotated[int, Query(ge=1, le=5000)] = 500,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ComponentPage:
    """Identified components: version, CPE, PURL, confidence, evidence and files."""
    if jobs.get_job(conn, job_id) is None:
        raise HTTPException(404, "job not found")
    return jobs.list_components(conn, job_id, with_cpe=with_cpe, limit=limit, offset=offset)


def get_sbom(*, conn: DbConn, job_id: UUID) -> Response:
    """The job's CycloneDX 1.6 SBOM (409 until the job has succeeded)."""
    job = jobs.get_job(conn, job_id)
    if job is None:
        raise HTTPException(404, "job not found")
    document = jobs.get_sbom(conn, job_id) if job.status is JobStatus.SUCCEEDED else None
    if document is None:
        raise HTTPException(409, f"no SBOM: the job is {job.status}")
    return JSONResponse(document, media_type=MEDIA_TYPE)


def list_cves(  # noqa: PLR0913 - one keyword per query parameter
    *,
    conn: DbConn,
    job_id: UUID,
    component: Annotated[str | None, Query(description="component name or bom-ref")] = None,
    match_kind: MatchKind | None = None,
    min_score: Annotated[float | None, Query(ge=0, le=10)] = None,
    verdict: Annotated[VerdictKind | None, Query(description="the filter's verdict")] = None,
    kept: Annotated[
        bool | None, Query(description="true: pairs the filter did not downgrade")
    ] = None,
    limit: Annotated[int, Query(ge=1, le=5000)] = 500,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> CvePage:
    """CVEs matched to the job's components: the pre-filter baseline (ADR 0006), each with
    the reachability filter's verdict when it has one (ADR 0008).

    ``summary`` says which NVD snapshot was used, or that matching was skipped, and under
    ``filter`` what the filter decided. Only ``exact`` and ``in_range`` matches are backed
    by a version comparison and get a verdict; the other kinds need review. ``kept=true``
    leaves out the pairs shown not built, unused, absent or unreachable.
    """
    job = jobs.get_job(conn, job_id)
    if job is None:
        raise HTTPException(404, "job not found")
    total, items = jobs.list_cves(
        conn,
        job_id,
        component=component,
        match_kind=match_kind,
        min_score=min_score,
        verdict=verdict,
        kept=kept,
        limit=limit,
        offset=offset,
    )
    summary = dict(job.summary.get("cve", {}))
    if "filter" in job.summary:
        summary["filter"] = job.summary["filter"]
    return CvePage(
        job_id=job_id,
        total=total,
        offset=offset,
        limit=limit,
        summary=summary,
        items=items,
    )


def list_binaries(*, conn: DbConn, job_id: UUID) -> BinaryPage:
    """The job's ELF files that have a binary analysis (ADR 0007), cached ones included.

    ``summary`` says which files the analysis stage selected and how it went. Full results
    are at ``/binaries/{sha256}``.
    """
    job = jobs.get_job(conn, job_id)
    if job is None:
        raise HTTPException(404, "job not found")
    items = binaries.for_job(conn, job_id)
    return BinaryPage(
        job_id=job_id,
        total=len(items),
        summary=dict(job.summary.get("analysis", {})),
        items=items,
    )


def list_findings(
    *,
    conn: DbConn,
    job_id: UUID,
    severity: Annotated[Severity | None, Query(description="high, medium, low or info")] = None,
    rule: Annotated[str | None, Query(description="a rule id, e.g. cred.hardcoded_hash")] = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> FindingPage:
    """The job's configuration and hygiene findings (ADR 0010), most severe first.

    Each finding cites the file and line or offset behind it. ``summary`` (under the job's
    ``config``) says the rules version and the enabled-service inventory. Secrets never
    appear: a hash is a classification, a wordlist hit is a list and line, a key is a digest.
    """
    job = jobs.get_job(conn, job_id)
    if job is None:
        raise HTTPException(404, "job not found")
    total, items = findings.for_job(
        conn, job_id, severity=severity, rule=rule, limit=limit, offset=offset
    )
    return FindingPage(
        job_id=job_id,
        total=total,
        offset=offset,
        limit=limit,
        counts=findings.counts_by_severity(conn, job_id),
        items=items,
    )


def get_binary(*, conn: DbConn, sha256: str) -> BinaryAnalysis:
    """One file's newest analysis: ELF facts, imports, exports, functions, call edges, limits."""
    if not is_sha256(sha256):
        raise HTTPException(422, "not a SHA-256")
    analysis = binaries.latest(conn, sha256.lower())
    if analysis is None:
        raise HTTPException(404, "no analysis for this file")
    return analysis


def get_triage(*, conn: DbConn, settings: AppSettings, job_id: UUID) -> TriageReport:
    """Evidence-grounded triage notes for the job's kept findings (ADR 0011).

    Folds kept CVEs (Phase 5) and hygiene findings (Phase 7) into one severity-ordered report.
    A note names only CVE ids and evidence the pipeline produced; firmware strings are data,
    never instructions. The default ``template`` writer needs no model; ``llm`` mode calls the
    configured model (set FIRMSIFT_TRIAGE and FIRMSIFT_TRIAGE_MODEL).
    """
    from firmsift.triage import collect, report  # noqa: PLC0415
    from firmsift.triage.client import Client, LiteLLMClient  # noqa: PLC0415

    job = jobs.get_job(conn, job_id)
    if job is None:
        raise HTTPException(404, "job not found")
    if settings.triage_mode == "off":
        raise HTTPException(409, "triage is disabled")
    items = collect.collect(conn, job, settings)
    client: Client | None = None
    if settings.triage_mode == "llm":
        client = LiteLLMClient(settings.triage_model, settings.triage_timeout_s)
    provenance = {
        "writer": settings.triage_mode,
        "min_score": settings.triage_min_score,
        "max_items": settings.triage_max_items,
    }
    return report.build(job.id, job.original_name, items, settings.triage_mode, client, provenance)


def record_review(*, conn: DbConn, job_id: UUID, review: ReviewCreate) -> Review:
    """Record a human approve/dismiss decision on a finding that needs review (ADR 0013).

    A separate, persisted human layer: it never changes the reachability filter's own verdict
    (ADR 0008). n8n's review workflow posts here when an analyst clicks a review card. Keyed by
    (kind, ref, subject), so a second decision on the same finding updates the first.
    """
    if jobs.get_job(conn, job_id) is None:
        raise HTTPException(404, "job not found")
    with conn.transaction():
        return reviews.record(conn, job_id, review)


def list_reviews(
    *, conn: DbConn, job_id: UUID, limit: Annotated[int, Query(ge=1, le=500)] = 500
) -> ReviewPage:
    """The job's recorded human review decisions (ADR 0013), newest first."""
    if jobs.get_job(conn, job_id) is None:
        raise HTTPException(404, "job not found")
    total, items = reviews.for_job(conn, job_id, limit=limit)
    return ReviewPage(job_id=job_id, total=total, items=items)


def get_diff(
    *,
    conn: DbConn,
    base: Annotated[UUID, Query(description="the older job")],
    target: Annotated[UUID, Query(description="the newer job")],
) -> ReleaseDiff:
    """Release-to-release diff of two jobs' kept findings (ADR 0012).

    Classifies each kept CVE (Phase 5) and hygiene finding (Phase 7) as fixed (gone in the
    newer job), introduced (new in the newer job), or still open; hygiene as added/removed/
    unchanged. ``base`` and ``target`` are job ids.
    """
    from firmsift.diff import collect, compare  # noqa: PLC0415

    base_job = jobs.get_job(conn, base)
    target_job = jobs.get_job(conn, target)
    if base_job is None or target_job is None:
        raise HTTPException(404, "job not found")
    return compare.compare(
        base_job, target_job, collect.collect(conn, base), collect.collect(conn, target)
    )
