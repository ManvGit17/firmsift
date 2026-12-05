"""FirmSift command line: database migrations, the intake API, the unpack worker."""

from __future__ import annotations

import argparse
import logging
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


def main(argv: list[str] | None = None) -> int:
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
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
