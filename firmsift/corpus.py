"""Download firmware images listed in ``eval/corpus/images.csv`` and verify their SHA-256.

Images are untrusted data. This module only downloads and hashes them: it never opens,
unpacks or executes their contents. Images are stored outside the repository (default
``~/firmsift-data/images``, override with ``FIRMSIFT_DATA``) and are never committed.
"""

from __future__ import annotations

import argparse
import csv
import os
import sys
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import IO

from firmsift.streams import SizeLimitError, copy_hashing, sha256_file

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CORPUS = REPO_ROOT / "eval" / "corpus" / "images.csv"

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
    # An empty FIRMSIFT_DATA (as in .env.example) means "use the default".
    return Path(os.environ.get("FIRMSIFT_DATA") or Path.home() / "firmsift-data") / "images"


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
    try:
        with opener(image.url) as response, part.open("wb") as out:
            try:
                sha256, written = copy_hashing(response, out, image.size)
            except SizeLimitError:
                raise CorpusError(
                    f"{image.name}: download exceeds expected {image.size} bytes"
                ) from None
        if written != image.size:
            raise CorpusError(f"{image.name}: got {written} bytes, expected {image.size}")
        if sha256 != image.sha256:
            raise CorpusError(f"{image.name}: SHA-256 mismatch, download discarded")
        part.chmod(0o444)
        part.replace(dest)
    finally:
        part.unlink(missing_ok=True)
    return dest


def record(
    name: str,
    url: str,
    size: int,
    dest_dir: Path,
    corpus: list[CorpusImage],
    opener: Opener = _urlopen,
) -> tuple[Path, str]:
    """Trust on first use, for an image whose publisher gives no checksum (IoTGoat).

    Downloads ``url`` (capped at ``size`` bytes) as ``name`` and returns its path and SHA-256.
    The caller then writes that hash into the corpus CSV with ``hash_source`` ``tofu:<date>``,
    and every later fetch is verified against it. An image already in the corpus is fetched
    and verified as usual, so a different download under a recorded name is refused. An
    existing file under ``name`` that the corpus doesn't vouch for is refused too.
    """
    if "/" in name or name.startswith("."):
        raise CorpusError(f"{name}: name must be a plain file name")
    if not url.startswith("https://"):
        raise CorpusError(f"{name}: only https URLs are allowed, got {url!r}")
    known = {i.name: i for i in corpus}
    if name in known:
        image = known[name]
        if image.url != url or image.size != size:
            raise CorpusError(f"{name}: already in the corpus with a different URL or size")
        return fetch(image, dest_dir, opener), image.sha256
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / name
    if dest.exists():
        raise CorpusError(f"{dest} exists but is not in the corpus; remove it first")
    part = dest.with_name(dest.name + ".part")
    try:
        with opener(url) as response, part.open("wb") as out:
            try:
                sha256, written = copy_hashing(response, out, size)
            except SizeLimitError:
                raise CorpusError(f"{name}: download exceeds expected {size} bytes") from None
        if written != size:
            raise CorpusError(f"{name}: got {written} bytes, expected {size}")
        part.chmod(0o444)
        part.replace(dest)
    finally:
        part.unlink(missing_ok=True)
    return dest, sha256


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fetch and SHA-256-verify corpus firmware images.")
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    parser.add_argument("--dest", type=Path, default=None, help="default: $FIRMSIFT_DATA/images")
    parser.add_argument("--only", action="append", help="image name to fetch (repeatable)")
    parser.add_argument(
        "--record",
        metavar="NAME",
        help="trust on first use: download --url (exactly --size bytes) as NAME, print its SHA-256",
    )
    parser.add_argument("--url")
    parser.add_argument("--size", type=int)
    args = parser.parse_args(argv)

    dest_dir: Path = args.dest or data_dir()
    images = load_corpus(args.corpus)
    if args.record:
        if not args.url or not args.size:
            parser.error("--record needs --url and --size")
        try:
            path, sha256 = record(args.record, args.url, args.size, dest_dir, images)
        except CorpusError as exc:
            print(f"FAIL {exc}", file=sys.stderr)
            return 1
        print(f"RECORDED {path}  sha256={sha256}  (add it to {args.corpus} as tofu)")
        return 0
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
