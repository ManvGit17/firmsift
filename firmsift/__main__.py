"""FirmSift command line: migrations, the intake API, the worker, SBOM generation."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Any
from uuid import UUID

from firmsift import __version__
from firmsift.config import Settings


def _migrate(settings: Settings) -> int:
    from firmsift.store.db import connect, migrate  # noqa: PLC0415 - keep --version fast

    with connect(settings.database_url) as conn:
        applied = migrate(conn)
    print(f"applied: {', '.join(applied) or 'nothing (up to date)'}")
    return 0


def _api(settings: Settings, host: str, port: int) -> int:
    import uvicorn  # noqa: PLC0415

    from firmsift.intake.api import create_app  # noqa: PLC0415

    uvicorn.run(create_app(settings), host=host, port=port)
    return 0


def _worker(settings: Settings, once: bool) -> int:
    from firmsift.unpack.worker import run_worker  # noqa: PLC0415

    return run_worker(settings, once=once)


def _purge(settings: Settings, job_id: UUID) -> int:
    from firmsift.unpack.sandbox import volume_remove  # noqa: PLC0415
    from firmsift.unpack.unblob import volume_name  # noqa: PLC0415

    removed = volume_remove(volume_name(job_id))
    print(f"{volume_name(job_id)}: {'removed' if removed else 'not removed'}")
    return 0 if removed else 1


def _print_components(summary: dict[str, Any], components: list[Any]) -> None:
    for c in components:
        cpe = c.cpe or "-"
        print(f"  {c.confidence:4.2f}  {c.name:<22} {c.version or '?':<14} {c.cpe_source:<8} {cpe}")
    keys = ("components", "with_cpe", "unmapped", "confidence", "version_conflicts")
    print("summary:", json.dumps({k: summary.get(k) for k in keys}))
    for gap in summary.get("coverage_gaps", []):
        print(f"coverage gap: {gap}")


def _identify(settings: Settings, job_id: UUID) -> int:
    from firmsift.store import jobs  # noqa: PLC0415
    from firmsift.store.db import connect  # noqa: PLC0415
    from firmsift.unpack.unblob import StageError  # noqa: PLC0415
    from firmsift.unpack.worker import reidentify  # noqa: PLC0415

    with connect(settings.database_url) as conn:
        job = jobs.get_job(conn, job_id)
        if job is None:
            print(f"job {job_id} not found", file=sys.stderr)
            return 1
        try:
            summary = reidentify(conn, job, settings)
        except StageError as exc:
            print(f"{exc.code}: {exc.message}", file=sys.stderr)
            return 1
        _print_components(summary, jobs.list_components(conn, job_id, limit=5000).items)
    return 0


def _resolve_image(image: str) -> Path | None:
    from firmsift.corpus import data_dir  # noqa: PLC0415

    path = Path(image)
    if path.is_file():
        return path
    by_name = data_dir() / image
    return by_name if "/" not in image and by_name.is_file() else None


def _sbom(settings: Settings, image: str, out: Path | None, fresh: bool) -> int:  # noqa: PLR0911
    from firmsift.intake.store import IntakeError, put_stream  # noqa: PLC0415
    from firmsift.schemas import JobSource, JobStatus  # noqa: PLC0415
    from firmsift.store import jobs  # noqa: PLC0415
    from firmsift.store.db import connect, migrate  # noqa: PLC0415
    from firmsift.unpack.sandbox import volume_exists  # noqa: PLC0415
    from firmsift.unpack.unblob import StageError, volume_name  # noqa: PLC0415
    from firmsift.unpack.worker import process_job, reidentify  # noqa: PLC0415

    path = _resolve_image(image)
    if path is None:
        print(f"{image}: not a file, nor an image in the corpus data dir", file=sys.stderr)
        return 1
    with connect(settings.database_url) as conn:
        migrate(conn)
        try:
            with path.open("rb") as fh:
                stored = put_stream(fh, settings.store_dir, settings.max_image_bytes)
        except IntakeError as exc:
            print(f"{path}: {exc.message}", file=sys.stderr)
            return 1
        job = None if fresh else jobs.latest_succeeded(conn, stored.sha256)
        if job is not None and volume_exists(volume_name(job.id)):
            print(f"re-identifying job {job.id} (its extracted tree is kept; --fresh to unpack)")
            try:
                reidentify(conn, job, settings)
            except StageError as exc:
                print(f"{exc.code}: {exc.message}", file=sys.stderr)
                return 1
        else:
            created = jobs.create_job(
                conn,
                source=JobSource.UPLOAD,
                sha256=stored.sha256,
                size=stored.size,
                original_name=path.name,
            )
            claimed = jobs.claim(conn, created.id)
            if claimed is None:
                print(f"job {created.id} was taken by a running worker", file=sys.stderr)
                return 1
            print(f"job {claimed.id}: unpacking and identifying {path.name}")
            if process_job(conn, claimed, settings) is not JobStatus.SUCCEEDED:
                failed = jobs.get_job(conn, claimed.id)
                detail = f"{failed.error_code}: {failed.error}" if failed else "unknown"
                print(f"job {claimed.id} failed: {detail}", file=sys.stderr)
                return 1
            job = claimed
        document = jobs.get_sbom(conn, job.id)
        done = jobs.get_job(conn, job.id)
        if document is None or done is None:
            print(f"job {job.id} has no SBOM", file=sys.stderr)
            return 1
        target = out or settings.data_dir / "sboms" / f"{stored.sha256}.cdx.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
        _print_components(
            done.summary.get("identify", {}), jobs.list_components(conn, job.id, limit=5000).items
        )
        print(f"wrote {target} (CycloneDX {document.get('specVersion')}, validated)")
    return 0


def main(argv: list[str] | None = None) -> int:  # noqa: PLR0911 - one return per command
    parser = argparse.ArgumentParser(prog="firmsift", description=__doc__)
    parser.add_argument("--version", action="version", version=f"firmsift {__version__}")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("migrate", help="apply database migrations")
    api = sub.add_parser("api", help="run the intake API")
    api.add_argument("--host", default="127.0.0.1")
    api.add_argument("--port", type=int, default=8000)
    worker = sub.add_parser("worker", help="run the sandboxed unpack worker")
    worker.add_argument("--once", action="store_true", help="process at most one job, then exit")
    purge = sub.add_parser("purge-job", help="delete a job's extracted-tree volume")
    purge.add_argument("job_id", type=UUID)
    ident = sub.add_parser("identify", help="re-run identification on a finished job")
    ident.add_argument("job_id", type=UUID)
    sbom = sub.add_parser("sbom", help="unpack + identify an image and write its CycloneDX SBOM")
    sbom.add_argument("image", help="a file path, or an image name from the corpus data dir")
    sbom.add_argument(
        "-o", "--out", type=Path, help="default: $FIRMSIFT_DATA/sboms/<sha256>.cdx.json"
    )
    sbom.add_argument("--fresh", action="store_true", help="unpack again even if a job exists")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    settings = Settings()
    match args.command:
        case "migrate":
            return _migrate(settings)
        case "api":
            return _api(settings, args.host, args.port)
        case "worker":
            return _worker(settings, args.once)
        case "purge-job":
            return _purge(settings, args.job_id)
        case "identify":
            return _identify(settings, args.job_id)
        case "sbom":
            return _sbom(settings, args.image, args.out, args.fresh)
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
