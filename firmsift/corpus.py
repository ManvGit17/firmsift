"""Download firmware images listed in ``eval/corpus/images.csv`` and verify their SHA-256.

Images are untrusted data. This module only downloads and hashes them: it never opens,
unpacks or executes their contents. Images are stored outside the repository (default
``~/firmsift-data/images``, override with ``FIRMSIFT_DATA``) and are never committed.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import os
import sys
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import IO

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CORPUS = REPO_ROOT / "eval" / "corpus" / "images.csv"
CHUNK = 1 << 20

Opener = Callable[[str], IO[bytes]]


class CorpusError(Exception):
    """A corpus entry is invalid or a download failed verification."""


@dataclass(frozen=True)
class CorpusImage:
    name: str
    url: str
    sha256: str
    size: int
    hash_source: str
    source: str
    licence: str


def data_dir() -> Path:
    return Path(os.environ.get("FIRMSIFT_DATA", Path.home() / "firmsift-data")) / "images"


def load_corpus(path: Path) -> list[CorpusImage]:
    """Parse and validate the corpus CSV."""
    images: list[CorpusImage] = []
    with path.open(newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            image = CorpusImage(
                name=row["name"],
                url=row["url"],
                sha256=row["sha256"].lower(),
                size=int(row["size"]),
                hash_source=row["hash_source"],
                source=row["source"],
                licence=row["licence"],
            )
            if not image.url.startswith("https://"):
                raise CorpusError(f"{image.name}: only https URLs are allowed, got {image.url!r}")
            if len(image.sha256) != 64 or any(c not in "0123456789abcdef" for c in image.sha256):
                raise CorpusError(f"{image.name}: sha256 must be 64 hex characters")
            if "/" in image.name or image.name.startswith("."):
                raise CorpusError(f"{image.name}: name must be a plain file name")
            images.append(image)
    return images


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def _urlopen(url: str) -> IO[bytes]:
    if not url.startswith("https://"):
        raise CorpusError(f"refusing non-https URL {url!r}")
    response: IO[bytes] = urllib.request.urlopen(url, timeout=60)  # noqa: S310 - https enforced above
    return response


def fetch(image: CorpusImage, dest_dir: Path, opener: Opener = _urlopen) -> Path:
    """Download ``image`` into ``dest_dir`` unless a verified copy exists; return its path.

    The download is capped at the expected size and verified before it replaces anything,
    so a wrong or oversized file never appears under the final name.
    """
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / image.name
    if dest.exists():
        if sha256_file(dest) != image.sha256:
            raise CorpusError(f"{dest} exists but its SHA-256 does not match the corpus")
        return dest

    part = dest.with_name(dest.name + ".part")
    digest = hashlib.sha256()
    written = 0
    try:
        with opener(image.url) as response, part.open("wb") as out:
            while chunk := response.read(CHUNK):
                written += len(chunk)
                if written > image.size:
                    raise CorpusError(f"{image.name}: download exceeds expected {image.size} bytes")
                digest.update(chunk)
                out.write(chunk)
        if written != image.size:
            raise CorpusError(f"{image.name}: got {written} bytes, expected {image.size}")
        if digest.hexdigest() != image.sha256:
            raise CorpusError(f"{image.name}: SHA-256 mismatch, download discarded")
        part.chmod(0o444)
        part.replace(dest)
    finally:
        part.unlink(missing_ok=True)
    return dest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fetch and SHA-256-verify corpus firmware images.")
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    parser.add_argument("--dest", type=Path, default=None, help="default: $FIRMSIFT_DATA/images")
    parser.add_argument("--only", action="append", help="image name to fetch (repeatable)")
    args = parser.parse_args(argv)

    dest_dir: Path = args.dest or data_dir()
    images = load_corpus(args.corpus)
    if args.only:
        wanted = set(args.only)
        images = [i for i in images if i.name in wanted]
        if missing := wanted - {i.name for i in images}:
            parser.error(f"not in corpus: {', '.join(sorted(missing))}")
    for image in images:
        try:
            path = fetch(image, dest_dir)
        except CorpusError as exc:
            print(f"FAIL {exc}", file=sys.stderr)
            return 1
        print(f"OK   {path}  sha256={image.sha256}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
