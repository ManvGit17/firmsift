"""Pydantic models shared across stages: jobs, the extracted-file inventory, walker output."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class JobStatus(StrEnum):
    QUEUED = "queued"
    FETCHING = "fetching"
    UNPACKING = "unpacking"
    WALKING = "walking"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class JobSource(StrEnum):
    UPLOAD = "upload"
    URL = "url"


class FileKind(StrEnum):
    BINARY = "binary"
    LIBRARY = "library"
    KERNEL_MODULE = "kernel_module"
    SCRIPT = "script"
    CONFIG = "config"
    CERT_KEY = "cert_key"
    SYMLINK = "symlink"
    OTHER = "other"


class Job(BaseModel):
    id: UUID
    status: JobStatus
    source: JobSource
    original_name: str | None
    url: str | None
    sha256: str
    size: int | None
    error_code: str | None
    error: str | None
    summary: dict[str, Any]
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class JobFile(BaseModel):
    """One entry of the inventory. Also the walker's per-file output (extra keys rejected)."""

    model_config = ConfigDict(extra="forbid")

    path: str
    rootfs: str | None
    rootfs_path: str | None
    kind: FileKind
    size: int = Field(ge=0)
    mode: int = Field(ge=0)
    sha256: str | None
    link_target: str | None
    flags: list[str]
    detail: dict[str, Any] | None


class FilePage(BaseModel):
    job_id: UUID
    total: int
    offset: int
    limit: int
    items: list[JobFile]


class WalkOutput(BaseModel):
    """What ``firmsift/unpack/walk.py`` prints, validated before anything is stored."""

    model_config = ConfigDict(extra="forbid")

    version: Literal[1]
    rootfs: list[str]
    files: list[JobFile]
    counts: dict[str, int]
    dirs: int
    skipped_special: int
    truncated: bool
    unblob: dict[str, Any] | None
    memory_peak_bytes: int | None
