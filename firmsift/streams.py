"""Hash-while-copying helpers shared by corpus downloads and job intake.

They only move and hash bytes: nothing here parses or interprets firmware content.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import IO

CHUNK = 1 << 20
_SHA256 = re.compile(r"[0-9a-f]{64}")


class SizeLimitError(ValueError):
    """The stream was longer than the allowed maximum."""


def is_sha256(value: str) -> bool:
    return _SHA256.fullmatch(value) is not None


def copy_hashing(src: IO[bytes], dst: IO[bytes], max_bytes: int) -> tuple[str, int]:
    """Copy ``src`` to ``dst``; return ``(sha256 hex, byte count)``.

    Raises :class:`SizeLimitError` as soon as more than ``max_bytes`` arrive, so an
    oversized stream is never written in full.
    """
    digest = hashlib.sha256()
    written = 0
    while chunk := src.read(CHUNK):
        written += len(chunk)
        if written > max_bytes:
            raise SizeLimitError(f"stream exceeds {max_bytes} bytes")
        digest.update(chunk)
        dst.write(chunk)
    return digest.hexdigest(), written


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(CHUNK):
            digest.update(chunk)
    return digest.hexdigest()
