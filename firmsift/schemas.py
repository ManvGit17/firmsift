"""Pydantic models shared across stages: jobs, the file inventory, walker and scanner output,
identified components, CVE matches."""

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
    IDENTIFYING = "identifying"
    MATCHING = "matching"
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


# --- Phase 2: what firmsift/identify/scan.py prints (validated before use) ---------------


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PackageRecord(_Strict):
    """One installed package from a package database inside the firmware."""

    manager: Literal["opkg", "dpkg"]
    name: str
    version: str
    architecture: str | None
    source: str | None
    source_name: str | None
    license: str | None
    cpe_id: str | None
    provides: list[str]
    files: list[str]
    files_truncated: bool


class RootfsEvidence(_Strict):
    path: str
    os_release: dict[str, str] | None
    openwrt_release: dict[str, str] | None
    package_manager: Literal["opkg", "dpkg"] | None
    apk_db: bool
    packages: list[PackageRecord]
    module_dirs: list[str]
    notes: list[str]


class SignatureLocation(_Strict):
    path: str
    rootfs: str | None
    rootfs_path: str | None


class SignatureHit(_Strict):
    """A version banner found in one or more files (aggregated by component and version)."""

    component: str
    version: str
    count: int = Field(ge=1)
    example: str
    locations: list[SignatureLocation]


class ScanStats(_Strict):
    files: int = Field(ge=0)
    bytes: int = Field(ge=0)
    skipped_large: int = Field(ge=0)
    truncated: bool


class IdentifyOutput(_Strict):
    version: Literal[1]
    rootfs: list[RootfsEvidence]
    signatures: list[SignatureHit]
    scanned: ScanStats


# --- Phase 2: identified components ---------------------------------------------------


class VersionKind(StrEnum):
    RELEASE = "release"  # an upstream release version (package DB and/or banner)
    SNAPSHOT = "snapshot"  # a git snapshot; any version shown came from a banner
    BASE_SNAPSHOT = "base_snapshot"  # "2.4.7.git-<date>": a snapshot after a release
    DEVEL = "devel"  # a "-devel" banner: between two releases
    UNKNOWN = "unknown"  # no usable version
    OTHER = "other"  # a distribution-specific version with no upstream meaning


class CpeSource(StrEnum):
    CONTROL = "control"  # the firmware's own package metadata (OpenWrt CPE-ID)
    CATALOG = "catalog"  # FirmSift's reviewed catalog (firmsift/identify/catalog.toml)
    NONE = "none"


class IdentityMethod(_Strict):
    technique: Literal["manifest-analysis", "binary-analysis", "filename", "other"]
    confidence: float = Field(ge=0, le=1)
    value: str


class Component(_Strict):
    bom_ref: str
    name: str
    version: str | None
    version_kind: VersionKind
    type: Literal["application", "library", "operating-system", "device-driver"]
    cpe: str | None
    cpe_source: CpeSource
    purl: str | None
    confidence: float = Field(ge=0, le=1)
    methods: list[IdentityMethod]
    packages: list[str]  # "<name> <full distro version>"
    files: list[str]  # paths inside the root filesystem
    properties: dict[str, str]


class ComponentPage(BaseModel):
    job_id: UUID
    total: int
    offset: int
    limit: int
    items: list[Component]


# --- Phase 3: CVE matches -------------------------------------------------------------------


class MatchKind(StrEnum):
    """How strong the version evidence behind a CVE match is (ADR 0006)."""

    EXACT = "exact"  # NVD names this exact version
    IN_RANGE = "in_range"  # the version is inside NVD's range
    ALL_VERSIONS = "all_versions"  # NVD lists the product with no version or range
    UNDETERMINED = "undetermined"  # the versions could not be compared, or an update field
    VERSION_UNKNOWN = "version_unknown"  # the component has no version (CPE version '*')


class CveMatch(_Strict):
    bom_ref: str
    component: str
    version: str | None
    cve_id: str
    match_kind: MatchKind
    criteria: str  # the NVD CPE match that hit
    version_range: str  # NVD's bounds as text, e.g. ">=2.0 <2.83"
    platform_assumed: bool  # a "running on" platform node was assumed present
    cvss_score: float | None
    severity: str | None
    cvss_version: str | None
    published: str | None
    snapshot_id: str


class CvePage(BaseModel):
    job_id: UUID
    total: int
    offset: int
    limit: int
    summary: dict[str, Any]
    items: list[CveMatch]
