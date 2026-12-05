"""Content-addressed store for submitted images: ``<store>/<sha256>``, read-only (0444).

Images are untrusted. They are only streamed, hashed and stored here; nothing opens or
parses them outside the sandbox. The client's file name is kept in the database for
display and never used as a path.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import IO

from firmsift.streams import SizeLimitError, copy_hashing, is_sha256


class IntakeError(ValueError):
    """The submission was rejected. ``status`` is the HTTP status the API returns."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass(frozen=True)
class StoredImage:
    sha256: str
    size: int
    path: Path


def store_path(store_dir: Path, sha256: str) -> Path:
    if not is_sha256(sha256):
        raise ValueError("not a lowercase hex SHA-256")
    return store_dir / sha256


def put_stream(
    src: IO[bytes], store_dir: Path, max_bytes: int, expected_sha256: str | None = None
) -> StoredImage:
    """Stream ``src`` into the store; reject empty, oversized or hash-mismatched input."""
    store_dir.mkdir(parents=True, exist_ok=True)
    part = store_dir / f".incoming-{uuid.uuid4().hex}"
    try:
        with part.open("xb") as out:
            try:
                sha256, size = copy_hashing(src, out, max_bytes)
            except SizeLimitError:
                raise IntakeError(413, f"image exceeds the {max_bytes}-byte limit") from None
        if size == 0:
            raise IntakeError(400, "image is empty")
        if expected_sha256 is not None and sha256 != expected_sha256:
            raise IntakeError(422, f"SHA-256 mismatch: got {sha256}, expected {expected_sha256}")
        dest = store_path(store_dir, sha256)
        if not dest.exists():
            part.chmod(0o444)
            part.replace(dest)
        return StoredImage(sha256=sha256, size=size, path=dest)
    finally:
        part.unlink(missing_ok=True)
