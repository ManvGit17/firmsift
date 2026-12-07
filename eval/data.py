"""Prepare everything ``make eval`` reads (ADR 0009). This is the step that uses the network.

For every image in ``eval/corpus/images.csv``:

1. fetch and SHA-256-verify the image (``firmsift.corpus``);
2. run the pipeline on it (``firmsift sbom``: unpack, identify, match, analyse, filter),
   unless a succeeded job with a kept volume exists (``--fresh`` forces a new job);
3. fetch the filter's reference data for that job (``firmsift refdata``).

Then fetch and index each release's build truth listed in ``eval/corpus/buildtruth.csv``
(kernel-debug or SDK; tarballs deleted after indexing). Already-present data is reused.

    uv run python eval/data.py [--fresh] [--only NAME]
"""

from __future__ import annotations

import argparse
import subprocess
import sys

from firmsift.config import Settings
from firmsift.corpus import DEFAULT_CORPUS, data_dir, fetch, load_corpus
from firmsift.evaluation import buildtruth
from firmsift.reachability.refdata import Manifest, RefDataError
from firmsift.store import jobs
from firmsift.store.db import connect, migrate
from firmsift.unpack.sandbox import volume_exists
from firmsift.unpack.unblob import volume_name


def firmsift(*args: str) -> int:
    print("+ firmsift", " ".join(args), flush=True)
    return subprocess.run(  # noqa: S603 - fixed argv, no shell
        [sys.executable, "-m", "firmsift", *args], check=False
    ).returncode


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--fresh", action="store_true", help="unpack and analyse again")
    parser.add_argument("--only", action="append", help="corpus image name (repeatable)")
    args = parser.parse_args(argv)
    settings = Settings()
    images = load_corpus(DEFAULT_CORPUS)
    if args.only:
        images = [i for i in images if i.name in set(args.only)]
    for image in images:
        fetch(image, data_dir())
        with connect(settings.database_url) as conn:
            migrate(conn)
            job = jobs.latest_succeeded(conn, image.sha256)
        if args.fresh or job is None or not volume_exists(volume_name(job.id)):
            if firmsift("sbom", image.name, *(["--fresh"] if args.fresh else [])) != 0:
                return 1
            with connect(settings.database_url) as conn:
                job = jobs.latest_succeeded(conn, image.sha256)
        if job is None:
            print(f"{image.name}: the pipeline left no succeeded job", file=sys.stderr)
            return 1
        if firmsift("refdata", str(job.id)) != 0:
            return 1
    root = settings.refdata_dir
    manifest = Manifest.load(root)
    for artefact in buildtruth.load_artefacts().values():
        try:
            path = buildtruth.ensure(
                root, artefact, manifest, settings.unblob_image, settings.ghidra_image
            )
        except RefDataError as exc:
            print(f"build truth {artefact.release}: {exc}", file=sys.stderr)
            return 1
        index = buildtruth.load_index(root, artefact.release) or {}
        print(f"build truth {artefact.release}: {path} {buildtruth.summary(index)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
