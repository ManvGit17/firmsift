"""Pydantic models shared across stages: jobs, the file inventory, walker and scanner output,
identified components, CVE matches, binary analyses."""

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
    ANALYZING = "analyzing"
    FILTERING = "filtering"
    CHECKING = "checking"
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

    manager: Literal["opkg", "apk", "dpkg"]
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
    package_manager: Literal["opkg", "apk", "dpkg"] | None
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


# --- Phase 5: reachability verdicts (ADR 0008) ---------------------------------------------

VerdictKind = Literal[
    "not_built", "unused", "absent", "unreachable", "present", "reachable", "undecided"
]
Confidence = Literal["high", "medium"]
FixSource = Literal["kernel_files", "fix_diff", "description", "none"]
# Verdicts that mean "the vulnerable code is not in the image, or not reachable in it".
DOWNGRADED: frozenset[str] = frozenset({"not_built", "unused", "absent", "unreachable"})


class Verdict(_Strict):
    """One (component, CVE) pair's filter result; the evidence says why, in data."""

    bom_ref: str
    component: str
    cve_id: str
    verdict: VerdictKind
    tier: int | None = Field(default=None, ge=1, le=4)
    confidence: Confidence | None = None
    fix_source: FixSource
    evidence: dict[str, Any]
    filter_version: str

    @property
    def downgraded(self) -> bool:
        return self.verdict in DOWNGRADED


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
    # Phase 5 (ADR 0008): the reachability filter's verdict, when the pair has one.
    verdict: VerdictKind | None = None
    tier: int | None = None
    confidence: Confidence | None = None


class CvePage(BaseModel):
    job_id: UUID
    total: int
    offset: int
    limit: int
    summary: dict[str, Any]
    items: list[CveMatch]


# --- Phase 4: binary analysis (ADR 0007) --------------------------------------------------
# Addresses are hex strings ("0x4038ac") in the ELF file's own virtual addresses, whatever
# base Ghidra loaded the image at, so results don't depend on the analyser's choices.


class AnalysisStatus(StrEnum):
    OK = "ok"
    TIMEOUT = "timeout"  # the whole Ghidra run hit FIRMSIFT_ANALYZE_TIMEOUT_S before this file
    FAILED = "failed"  # the analyser crashed or printed nothing usable for this file
    NOT_ELF = "not_elf"  # FirmSift's ELF reader could not parse the file


class ElfFacts(_Strict):
    type: str  # exec, dyn or rel
    machine: str
    bits: int
    endian: Literal["little", "big"]
    entry: str
    interpreter: str | None
    linkage: Literal["dynamic", "static"] | None
    needed: list[str]
    soname: str | None
    rpath: str | None
    load_base: str | None
    section_headers: bool
    mips16: bool = False  # EF_MIPS_ARCH_ASE_M16: the file has MIPS16e code
    modinfo: dict[str, str] | None  # kernel modules: name, vermagic, depends, license


class BinaryFunction(_Strict):
    address: str
    name: str | None  # None when nothing names it (sstripped internal code)
    name_source: Literal["export", "symbol", "thunk", "analysis", "none"]
    size: int = Field(ge=0)
    thunk_of: str | None  # "import:<name>" or the address of the thunked function
    roots: list[Literal["entry", "init", "export"]]  # why the loader/program can start here
    address_taken: bool  # code or data (not linkage) holds its address
    indirect_sites: list[str]  # call instructions whose target is unknown
    mips16: bool = False  # decoded as MIPS16e code (bit 0 of a pointer to it is set)


class CallEdge(_Strict):
    caller: str
    callee: str  # a function address, or "import:<name>"
    kind: Literal["call", "computed", "tail"]


class BinaryAnalysis(_Strict):
    """Everything Phase 5 needs to ask "is this function present and reachable?"."""

    schema_version: Literal[1]
    sha256: str
    analyzer: str  # id of the analyser version (scripts, Ghidra image, options)
    status: AnalysisStatus
    kind: Literal["userland", "kernel_module"]
    elf: ElfFacts | None
    imports: list[str]  # undefined dynamic (or, for modules, .symtab) symbols
    exports: list[str]  # defined global functions and objects others can link to
    functions: list[BinaryFunction]
    edges: list[CallEdge]
    stats: dict[str, int]
    limits: list[str]  # what could not be determined, in words
    seconds: float | None  # for a Ghidra batch: the batch time divided by its files


class BinarySummary(BaseModel):
    """One analysed ELF file of a job, for ``GET /jobs/{id}/binaries``."""

    path: str
    rootfs_path: str | None
    kind: FileKind
    sha256: str
    components: list[str]
    analyzer: str
    status: AnalysisStatus
    stats: dict[str, int]
    limits: list[str]


class BinaryPage(BaseModel):
    job_id: UUID
    total: int
    summary: dict[str, Any]
    items: list[BinarySummary]


# --- Phase 7: configuration and hygiene checks (ADR 0010) ----------------------------------
# The scanner (firmsift/config_checks/scan.py) runs in the sandbox and emits evidence only:
# password hashes, key bytes and secret values never leave it. The rules turn evidence into
# findings on the host.

Severity = Literal["high", "medium", "low", "info"]


class Account(_Strict):
    user: str
    uid: int  # -1 when passwd has no matching entry
    shell: str
    hash_state: str  # empty, locked, md5crypt, sha256crypt, sha512crypt, des, other, ...
    path: str
    line: int
    weak: dict[str, Any] | None = None  # {"list": name, "line": n} if a wordlist matched


class UciOption(_Strict):
    kind: Literal["option", "list"]
    name: str
    line: int
    value: str | None = None  # absent for a secret-named option
    secret: bool = False
    value_len: int | None = None
    value_type: str | None = None  # literal, hex, crypt_hash


class UciSection(_Strict):
    type: str
    name: str | None
    line: int
    options: list[UciOption]


class UciConfig(_Strict):
    path: str
    sections: list[UciSection]


class InitService(_Strict):
    name: str
    path: str
    prog: str | None
    enabled_as: str | None  # the rc.d/S* name, or None if not enabled at boot
    bind_shell: bool


class InittabEntry(_Strict):
    line: int
    text: str


class KeyMaterial(_Strict):
    path: str
    kind: str  # pem_private_key, dropbear_host_key, dropbear_host_key_empty, authorized_keys
    bytes: int
    sha256: str | None


class ShippedDatabase(_Strict):
    path: str
    kind: str  # sqlite
    size: int


class RootfsHygiene(_Strict):
    path: str
    accounts: list[Account]
    credential_backups: list[dict[str, str]]
    configs: list[UciConfig]
    services: list[InitService]
    inittab: list[InittabEntry]
    package_signing: dict[str, Any]
    keys: list[KeyMaterial]
    databases: list[ShippedDatabase]


class HygieneOutput(_Strict):
    version: Literal[1]
    roots: list[RootfsHygiene]
    wordlists: list[str]


class FindingEvidence(_Strict):
    path: str
    line: int | None = None
    offset: int | None = None
    excerpt: str  # never a secret: a classification, a masked value or a quoted config line


class ConfigFinding(_Strict):
    """One configuration/hygiene problem, with the file evidence that supports it."""

    rule_id: str
    subject: str  # what it is about: a username, a service name, a file path
    severity: Severity
    confidence: Confidence
    title: str
    detail: str
    evidence: list[FindingEvidence]
    rules_version: str


class FindingPage(BaseModel):
    job_id: UUID
    total: int
    offset: int
    limit: int
    counts: dict[str, int]  # by severity
    items: list[ConfigFinding]


# --- Phase 8: evidence-grounded triage writer (ADR 0011) -----------------------------------
# The triage writer turns kept CVEs (Phase 5 verdicts) and hygiene findings (Phase 7) into
# short analyst notes. Grounding is mandatory: a note may name only CVE ids and evidence the
# pipeline produced, and firmware-derived strings are data, never instructions. The template
# writer builds a note deterministically from a TriagePacket; the optional LiteLLM writer is
# validated against the same packet. severity/confidence/verdict always come from the pipeline.

TriageKind = Literal["cve", "hygiene"]
WriterMode = Literal["template", "llm"]


class TriageEvidence(_Strict):
    """One citable fact the pipeline produced. ``source`` names the stage it came from;
    ``untrusted`` marks a value derived from the firmware image (attacker-controllable)."""

    label: str  # "symbol", "call path", "file", "verdict", "config line", ...
    value: str
    source: Literal["reachability", "hygiene", "nvd", "sbom"]
    untrusted: bool = False


class TriageItem(_Strict):
    """A kept finding to triage, with everything collect.py gathered for it (pipeline data
    only). ``id`` is a CVE id, or ``<rule_id>:<subject>`` for a hygiene finding."""

    kind: TriageKind
    id: str
    title: str
    subject: str  # the component (CVE) or the finding subject (hygiene)
    severity: Severity
    confidence: Confidence | None = None
    description: str | None = None  # NVD description (CVE) or the finding's detail (hygiene)
    verdict: VerdictKind | None = None  # the reachability verdict, CVE only
    fix_source: FixSource | None = None
    cvss_score: float | None = None
    evidence: list[TriageEvidence]


class TriagePacket(_Strict):
    """Everything the writer may use for one item, and nothing else: the item plus the closed
    set of CVE ids it is allowed to name. The prompt is built only from this."""

    item: TriageItem
    allowed_cve_ids: list[str]


class TriageNote(_Strict):
    """The grounded note for one item. ``severity``/``confidence`` are copied from the pipeline,
    never from the model; ``cve_ids`` is validated to be a subset of the packet's allowed set."""

    id: str
    kind: TriageKind
    subject: str
    severity: Severity
    confidence: Confidence | None = None
    verdict: VerdictKind | None = None
    what_it_is: str
    rationale: str
    suggested_action: str
    cited: list[str]  # the evidence values the note leans on
    cve_ids: list[str]  # CVE ids named in the note; a subset of allowed_cve_ids
    writer: WriterMode


class TriageReport(_Strict):
    job_id: UUID
    image: str | None = None
    counts: dict[str, int]  # by severity
    notes: list[TriageNote]
    writer: WriterMode
    provenance: dict[str, Any]  # commit, filter/rules versions, snapshot, how it was scoped


# --- Phase 9: release-to-release diff (ADR 0012) -------------------------------------------
# A diff compares two jobs' kept findings: the kept CVEs (Phase 5) and the hygiene findings
# (Phase 7). Each is keyed and classified server-side so the console only renders. CVEs are
# keyed by (component, cve_id): fixed = in base, gone in target; introduced = new in target;
# still_open = in both (both verdicts carried, so a verdict change shows). Hygiene is keyed by
# (rule_id, subject): removed / added / unchanged.

DiffState = Literal["fixed", "introduced", "still_open", "added", "removed", "unchanged"]


class DiffEntry(_Strict):
    """One finding placed on the base→target timeline. ``id`` is a CVE id, or
    ``<rule_id>:<subject>`` for a hygiene finding; ``kind`` says which."""

    kind: TriageKind
    id: str
    subject: str  # the component (CVE) or the finding subject (hygiene)
    title: str
    severity: Severity
    state: DiffState
    base_verdict: VerdictKind | None = None  # CVE only; the base job's reachability verdict
    target_verdict: VerdictKind | None = None  # CVE only; the target job's verdict
    cvss_score: float | None = None  # CVE only


class ReleaseDiff(_Strict):
    """What changed between two jobs. ``entries`` holds every finding with its ``state``;
    ``counts`` tallies the states. Deterministic: entries are severity/kind/id ordered."""

    base_job: UUID
    target_job: UUID
    base_image: str | None = None
    target_image: str | None = None
    base_release: str | None = None  # OpenWrt release parsed from the image name, when it is one
    target_release: str | None = None
    counts: dict[str, int]  # by DiffState
    entries: list[DiffEntry]


# --- Phase 10: human review decisions (ADR 0013) -------------------------------------------
# A reviewer approves or dismisses a finding that needs a human (typically a kept CVE the filter
# left ``undecided``, or a high-severity hygiene finding). This is a separate, persisted human
# layer: it never changes the filter's own verdict (ADR 0008). n8n's review workflow records a
# decision here when an analyst clicks approve/dismiss on a review card. Keyed like the diff, so
# a decision binds to one (kind, ref, subject) and a re-click updates rather than duplicates.

ReviewDecision = Literal["approve", "dismiss"]


class ReviewCreate(_Strict):
    """A decision to record. ``ref`` is the CVE id (cve) or the rule id (hygiene); ``subject`` is
    the component (cve) or the finding subject such as a file+line (hygiene)."""

    kind: TriageKind
    ref: str = Field(min_length=1, max_length=256)
    subject: str = Field(default="", max_length=512)
    decision: ReviewDecision
    note: str | None = Field(default=None, max_length=4000)
    reviewer: str | None = Field(default=None, max_length=256)


class Review(_Strict):
    """A recorded human decision on one finding."""

    job_id: UUID
    kind: TriageKind
    ref: str
    subject: str
    decision: ReviewDecision
    note: str | None = None
    reviewer: str | None = None
    decided_at: datetime


class ReviewPage(_Strict):
    """A job's recorded review decisions, newest first."""

    job_id: UUID
    total: int
    items: list[Review]
