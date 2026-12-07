"""Public reference data for the reachability filter (ADR 0008), fetched on the host.

Everything lives under ``FIRMSIFT_REFDATA`` (default ``<data>/refdata``):

- ``openwrt/<tag>/``: a shallow, sparse git checkout of OpenWrt at the release tag (the
  kernel configs, OpenWrt's kernel and mac80211 patches, ``include/kernel-*``, the mac80211
  package Makefile), and ``openwrt/<tag>.json``, the index FirmSift reads;
- ``trees/linux-<ver>.json.gz`` and ``trees/backports-<ver>.json.gz``: the file list, the
  text of every ``Makefile``/``Kbuild``, and an ``EXPORT_SYMBOL`` name → files index of a
  source tarball. The tarball is checked against the SHA-256 OpenWrt publishes for it,
  indexed as a stream and deleted; its URL and hash stay in the manifest;
- ``vulns/``: a ``--depth 1`` sparse clone of the kernel CNA's ``vulns.git`` (only
  ``cve/published/**/*.json``) and ``vulns-index.json.gz``;
- ``nvd-refs.json``: the NVD reference URLs of the userland CVEs FirmSift was asked about,
  read from the local NVD feed mirror;
- ``patches/``: fix-commit diffs fetched from those URLs (cached by URL hash);
- ``manifest.json``: what was fetched, from where, with which hash, when.

Rules: https only, a host allowlist re-checked on every redirect, size caps on every
download, no file kept that failed its published hash. Downloaded files are data: tarballs
and patches are parsed, never extracted or executed. The only decompressor that isn't the
standard library (zstd, for one backports release) runs in the pinned unblob image with no
network.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import tarfile
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any
from urllib.parse import unquote, urlsplit

import ijson

from firmsift.intake.fetch import make_opener
from firmsift.intake.store import IntakeError
from firmsift.streams import SizeLimitError, copy_hashing, sha256_file
from firmsift.unpack.sandbox import Mount, SandboxSpec, docker_run_argv

log = logging.getLogger("firmsift.refdata")

TREE_INDEX_VERSION = 2  # 2: Kconfig facts
OPENWRT_INDEX_VERSION = 2  # 2: OpenWrt build symbols
MANIFEST_VERSION = 1
OPENWRT_GIT = "https://github.com/openwrt/openwrt.git"
VULNS_GIT = "https://git.kernel.org/pub/scm/linux/security/vulns.git"
KERNEL_CDN = "https://cdn.kernel.org/pub"
# Hosts the tarballs come from. GitHub release downloads redirect to its asset hosts.
TARBALL_HOSTS = frozenset(
    {
        "cdn.kernel.org",
        "github.com",
        "mirror2.openwrt.org",  # 18.06's backports snapshot (hash-checked)
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    }
)
# Hosts fix patches are fetched from: the upstream repositories of the components in the
# corpus. A reference elsewhere is recorded as "host not allowed", never fetched.
PATCH_HOSTS = frozenset(
    {
        "github.com",
        "patch-diff.githubusercontent.com",
        "gitlab.com",
        "source.denx.de",
        "git.u-boot-project.org",  # source.denx.de's u-boot redirects here
        "w1.fi",
        "git.w1.fi",
        "thekelleys.org.uk",
        "git.alpinelinux.org",
        "git.openwrt.org",
        "git.busybox.net",
        "git.musl-libc.org",
        "git.libssh.org",
        "git.denx.de",
        "patchwork.ozlabs.org",
        "git.kernel.org",
    }
)
# Password wordlists the hygiene checks (ADR 0010) test shadow hashes against, inside the
# sandbox. Pinned to a SecLists release tag and commit; size-capped and SHA-256-checked.
WORDLIST_HOSTS = frozenset({"raw.githubusercontent.com"})
WORDLIST_MAX = 8 << 20
WORDLISTS: tuple[dict[str, str], ...] = (
    {
        "name": "mirai-botnet.txt",
        "url": "https://raw.githubusercontent.com/danielmiessler/SecLists/2024.3/"
        "Passwords/Malware/mirai-botnet.txt",
        "sha256": "9a3c87e86249235a954f7812ed6d37aedc3052b416807f801a92b1874321b0c1",
        "ref": "2024.3",
        "commit": "8cdbce84561f7e8bb2eb369c6221d6d4b78a5b85",
    },
)
TARBALL_MAX = 400 << 20
PATCH_MAX = 4 << 20
MAKEFILE_MAX = 1 << 20
SOURCE_MAX = 8 << 20
PATCHES_PER_CVE = 8
GIT_TIMEOUT_S = 1800
ZSTD_TIMEOUT_S = 900

Opener = Callable[[str], IO[bytes]]
Runner = Callable[[list[str], Path | None], str]


class RefDataError(Exception):
    """A download failed its hash or size check, or a source could not be determined."""


# ---------------------------------------------------------------------------- manifest


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


@dataclass
class Manifest:
    path: Path
    items: dict[str, dict[str, Any]] = field(default_factory=dict)

    @classmethod
    def load(cls, root: Path) -> Manifest:
        path = root / "manifest.json"
        items: dict[str, dict[str, Any]] = {}
        if path.is_file():
            items = json.loads(path.read_text()).get("items", {})
        return cls(path, items)

    def record(self, key: str, **entry: Any) -> None:
        self.items[key] = {**entry, "recorded": _now()}
        self.save()

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".part")
        body = {"version": MANIFEST_VERSION, "items": self.items}
        tmp.write_text(json.dumps(body, indent=2, sort_keys=True) + "\n")
        tmp.replace(self.path)


def write_json_gz(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".part")
    with gzip.open(tmp, "wt", encoding="utf-8") as fh:
        json.dump(data, fh, sort_keys=True)
    tmp.replace(path)


def read_json_gz(path: Path) -> Any:
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        return json.load(fh)


# ------------------------------------------------------------------- OpenWrt Makefiles

_MAKE_ASSIGN = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*(?::=|\?=|=)\s*(.*?)\s*$")


def parse_make_vars(text: str) -> dict[str, str]:
    """Simple ``NAME:=value`` / ``NAME = value`` assignments; later ones win."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        m = _MAKE_ASSIGN.match(line)
        if m:
            out[m.group(1)] = m.group(2)
    return out


@dataclass(frozen=True)
class Source:
    """A source tarball and the SHA-256 OpenWrt's build checks it against."""

    name: str  # "linux" or "backports"
    version: str  # the version FirmSift reports (backports: without OpenWrt's "-1")
    url: str
    sha256: str
    hash_from: str  # the OpenWrt file the hash was read from

    @property
    def key(self) -> str:
        return f"{self.name}-{self.version}"


def kernel_source(owrt: Path, version: str) -> Source:
    """The kernel tarball of ``version`` and its hash, from OpenWrt's ``include/`` files.

    19.07 keeps ``LINUX_VERSION-4.14 = .275`` and the hash in ``include/kernel-version.mk``;
    21.02 to 24.10 keep them in ``include/kernel-<major.minor>``, and 25.12 in
    ``target/linux/generic/kernel-<major.minor>``.
    """
    parts = version.split(".")
    if len(parts) < 2 or not all(p.isdigit() for p in parts):
        raise RefDataError(f"kernel version {version!r} is not numeric")
    series = ".".join(parts[:2])
    for rel in (
        f"include/kernel-{series}",
        f"target/linux/generic/kernel-{series}",
        "include/kernel-version.mk",
    ):
        path = owrt / rel
        if not path.is_file():
            continue
        values = parse_make_vars(path.read_text(errors="replace"))
        digest = values.get(f"LINUX_KERNEL_HASH-{version}", "").lower()
        if re.fullmatch(r"[0-9a-f]{64}", digest):
            url = f"{KERNEL_CDN}/linux/kernel/v{parts[0]}.x/linux-{version}.tar.xz"
            return Source("linux", version, url, digest, rel)
    raise RefDataError(f"OpenWrt publishes no hash for linux {version}")


def backports_source(owrt: Path) -> Source:
    """The backports tarball of OpenWrt's mac80211 package, from its Makefile."""
    rel = "package/kernel/mac80211/Makefile"
    path = owrt / rel
    if not path.is_file():
        raise RefDataError(f"{rel} not in the OpenWrt checkout")
    values = parse_make_vars(path.read_text(errors="replace"))
    pkg_version = values.get("PKG_VERSION", "")
    digest = values.get("PKG_HASH", "").lower()
    base = values.get("PKG_SOURCE_URL", "")
    name = values.get("PKG_SOURCE", "")
    if not pkg_version or not re.fullmatch(r"[0-9a-f]{64}", digest) or not base or not name:
        raise RefDataError(f"{rel}: PKG_VERSION, PKG_HASH, PKG_SOURCE_URL or PKG_SOURCE missing")

    def expand(value: str) -> str:
        return value.replace("$(PKG_VERSION)", pkg_version).replace("@KERNEL", KERNEL_CDN)

    url = expand(base).rstrip("/") + "/" + expand(name)
    if "$(" in url:
        raise RefDataError(f"{rel}: unexpanded variable in {url!r}")
    # 18.06 names OpenWrt's own source mirror over plain http; the same host serves https,
    # and the tarball is checked against PKG_HASH either way.
    url = re.sub(r"^http://(mirror2\.openwrt\.org|sources\.openwrt\.org)/", r"https://\1/", url)
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", pkg_version):
        version = pkg_version  # 18.06: a dated snapshot, not a kernel release
    else:
        version = re.sub(r"-\d+$", "", pkg_version)  # 4.19.237-1 is backports of 4.19.237
    return Source("backports", version, url, digest, rel)


# ------------------------------------------------------------------------------- git


def run_git(args: list[str], cwd: Path | None) -> str:
    env = {
        **os.environ,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_ASKPASS": "/bin/false",
    }
    argv = ["git", "-c", "protocol.allow=never", "-c", "protocol.https.allow=always", *args]
    proc = subprocess.run(  # noqa: S603 - fixed argv, no shell
        argv, cwd=cwd, env=env, capture_output=True, text=True, timeout=GIT_TIMEOUT_S, check=False
    )
    if proc.returncode != 0:
        raise RefDataError(f"git {args[0]} failed: {proc.stderr.strip()[-800:]}")
    return proc.stdout


def sparse_clone(
    url: str, dest: Path, patterns: list[str], ref: str | None, runner: Runner = run_git
) -> str:
    """A ``--depth 1`` clone with only ``patterns`` checked out; returns the commit."""
    if not (dest / ".git").is_dir():
        if dest.exists():
            shutil.rmtree(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        args = ["clone", "--depth", "1", "--filter=blob:none", "--no-checkout", "--no-tags"]
        if ref:
            args += ["--branch", ref]
        runner([*args, url, str(dest)], None)
    # Always (re)applied, so a checkout made with fewer patterns is completed.
    runner(["sparse-checkout", "set", "--no-cone", *patterns], dest)
    runner(["checkout"], dest)
    return runner(["rev-parse", "HEAD"], dest).strip()


def openwrt_patterns(target: str) -> list[str]:
    """The parts of the OpenWrt tree the filter reads (a few MB of a ~400 MB history)."""
    if not re.fullmatch(r"[a-z0-9_-]+", target):
        raise RefDataError(f"unexpected OpenWrt target {target!r}")
    return [
        "/include/kernel-*",
        "/package/kernel/mac80211/",
        "/package/kernel/linux/modules/",
        "/include/netfilter.mk",
        "/config/Config-kernel.in",
        "/target/linux/generic/",
        f"/target/linux/{target}/",
    ]


# ------------------------------------------------------------------------- downloads


def download(url: str, dest: Path, sha256: str, max_bytes: int, opener: Opener) -> tuple[str, int]:
    """Download to ``dest``; the file is kept only if its SHA-256 equals ``sha256``."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_name(dest.name + ".part")
    try:
        with opener(url) as response, part.open("wb") as fh:
            digest, size = copy_hashing(response, fh, max_bytes)
    except (OSError, IntakeError, SizeLimitError) as exc:
        part.unlink(missing_ok=True)
        message = exc.message if isinstance(exc, IntakeError) else str(exc)
        raise RefDataError(f"{url}: {message}") from None
    if digest != sha256:
        part.unlink(missing_ok=True)
        raise RefDataError(f"{url}: SHA-256 {digest} does not match the published {sha256}")
    part.replace(dest)
    return digest, size


# ------------------------------------------------------------------- tarball indexing

_EXPORT = re.compile(rb"\bEXPORT_SYMBOL(?:_GPL)?(?:_NS(?:_GPL)?)?\s*\(\s*([A-Za-z_]\w*)")
# Kbuild inputs: Makefile/Kbuild, their includes (Kbuild.platforms, Makefile.*), and the
# MIPS platform fragments (arch/mips/*/Platform) that name a platform's directories.
_KBUILD_NAMES = frozenset({"Makefile", "Kbuild", "Platform"})


def _members(stream: IO[bytes], mode: str) -> Iterator[tuple[str, tarfile.TarFile, Any]]:
    with tarfile.open(fileobj=stream, mode=mode) as tar:  # type: ignore[call-overload]
        for member in tar:
            if not member.isfile():
                continue
            # Strip the top-level directory (linux-4.14.275/, backports-4.19.237-1/).
            rel = member.name.split("/", 1)[1] if "/" in member.name else ""
            if rel and ".." not in rel.split("/"):
                yield rel, tar, member


_KC_ENTRY = re.compile(r"^(?:menu)?config\s+([A-Za-z0-9_]+)\s*$")
_KC_TYPE = re.compile(r"^(bool|tristate|string|hex|int)\b\s*(.*)$")
_KC_SELECT = re.compile(r"^select\s+([A-Za-z0-9_]+)\s*(?:if\s+(.*))?$")


def parse_kconfig(text: str, out: dict[str, dict[str, Any]]) -> None:  # noqa: PLR0912
    """Per symbol: whether it has a prompt, a default, and which symbols ``select`` it.

    A configuration file's ``# CONFIG_X is not set`` only holds for a symbol with a prompt
    that nothing selects; the kernel tier needs to know which symbols those are.
    """
    current: str | None = None
    in_help = False
    for raw in text.splitlines():
        if not raw.strip():
            continue
        if in_help:
            if raw[0] in " \t":
                continue
            in_help = False
        line = raw.strip()
        if raw[0] not in " \t":
            m = _KC_ENTRY.match(line)
            current = m.group(1) if m else None
            if current:
                out.setdefault(current, {"prompt": False, "default": False, "selected_by": []})
            continue
        if current is None:
            continue
        entry = out[current]
        if line in ("help", "---help---") or line.startswith("help "):
            in_help = True
            continue
        m = _KC_TYPE.match(line)
        if m:
            prompt = m.group(2)
            if prompt.startswith(('"', "'")):
                entry["prompt"] = True
                entry["prompt_if"] = entry.get("prompt_if", False) or " if " in prompt
        elif line.startswith("prompt"):
            entry["prompt"] = True
            entry["prompt_if"] = entry.get("prompt_if", False) or " if " in line
        elif line.startswith(("default", "def_bool", "def_tristate")):
            entry["default"] = True
        else:
            m = _KC_SELECT.match(line)
            if m:
                out.setdefault(m.group(1), {"prompt": False, "default": False, "selected_by": []})
                out[m.group(1)]["selected_by"].append([current, (m.group(2) or "").strip()])


def index_tar_stream(stream: IO[bytes], mode: str = "r|xz") -> dict[str, Any]:
    """File list, Makefile/Kbuild text, Kconfig facts and the EXPORT_SYMBOL index."""
    files: list[str] = []
    kbuild: dict[str, str] = {}
    kconfig: dict[str, dict[str, Any]] = {}
    exports: dict[str, list[str]] = {}
    for rel, tar, member in _members(stream, mode):
        files.append(rel)
        base = rel.rsplit("/", 1)[-1]
        wanted_kbuild = (
            base in _KBUILD_NAMES or base.startswith(("Kbuild.", "Makefile."))
        ) and member.size <= MAKEFILE_MAX
        wanted_kconfig = base.startswith("Kconfig") and member.size <= MAKEFILE_MAX
        wanted_source = rel.endswith((".c", ".S")) and member.size <= SOURCE_MAX
        if not (wanted_kbuild or wanted_kconfig or wanted_source):
            continue
        fh = tar.extractfile(member)
        if fh is None:
            continue
        data = fh.read()
        if wanted_kbuild:
            kbuild[rel] = data.decode("utf-8", "replace")
        elif wanted_kconfig:
            parse_kconfig(data.decode("utf-8", "replace"), kconfig)
        else:
            for m in _EXPORT.finditer(data):
                exports.setdefault(m.group(1).decode(), []).append(rel)
    return {
        "index_version": TREE_INDEX_VERSION,
        "files": sorted(files),
        "kbuild": kbuild,
        "kconfig": kconfig,
        "exports": {k: sorted(set(v)) for k, v in exports.items()},
    }


def zstd_stream_argv(image: str, path: Path) -> list[str]:
    """``zstd -dc`` in the pinned unblob image: no network, the tarball read-only."""
    spec = SandboxSpec(
        image=image,
        name=f"firmsift-zstd-{hashlib.sha256(str(path).encode()).hexdigest()[:12]}",
        command=["-d", "-c", "/in/source.tar.zst"],
        entrypoint="zstd",
        mounts=[Mount("bind", str(path), "/in/source.tar.zst", readonly=True)],
        memory="512m",
        cpus="1",
        pids_limit=16,
        tmpfs_size="16m",
    )
    argv = docker_run_argv(spec)
    return [*argv[:2], "--rm", *argv[2:]]


def index_tarball(path: Path, unblob_image: str) -> dict[str, Any]:
    if path.name.endswith(".tar.xz"):
        with path.open("rb") as fh:
            return index_tar_stream(fh, "r|xz")
    if path.name.endswith(".tar.zst"):
        proc = subprocess.Popen(  # noqa: S603 - fixed argv, no shell
            zstd_stream_argv(unblob_image, path),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if proc.stdout is None:  # pragma: no cover - stdout=PIPE always sets it
            raise RefDataError("zstd: no output pipe")
        try:
            index = index_tar_stream(proc.stdout, "r|")
        finally:
            proc.stdout.close()
            proc.wait(timeout=ZSTD_TIMEOUT_S)
        if proc.returncode != 0:
            err = proc.stderr.read().decode(errors="replace")[-400:] if proc.stderr else ""
            raise RefDataError(f"zstd failed on {path.name}: {err}")
        return index
    raise RefDataError(f"{path.name}: unsupported archive type")


def ensure_tree(
    root: Path,
    source: Source,
    manifest: Manifest,
    opener: Opener,
    unblob_image: str,
) -> Path:
    """Download, verify, index and delete the tarball, unless its index already exists."""
    out = root / "trees" / f"{source.key}.json.gz"
    if out.is_file() and read_json_gz(out).get("index_version") == TREE_INDEX_VERSION:
        return out
    name = source.url.rsplit("/", 1)[-1]
    tarball = root / "downloads" / name
    log.info("downloading %s", source.url)
    digest, size = download(source.url, tarball, source.sha256, TARBALL_MAX, opener)
    log.info("indexing %s (%d bytes)", name, size)
    try:
        index = index_tarball(tarball, unblob_image)
    finally:
        tarball.unlink(missing_ok=True)
    index |= {"name": source.name, "version": source.version, "url": source.url}
    write_json_gz(out, index)
    manifest.record(
        f"tree:{source.key}",
        url=source.url,
        sha256=digest,
        size=size,
        hash_from=source.hash_from,
        index=str(out.relative_to(root)),
        files=len(index["files"]),
        tarball_deleted=True,
    )
    return out


# -------------------------------------------------------------------- OpenWrt indexing

_DIFF_TARGET = re.compile(r"^\+\+\+ (?:b/)?(\S+)", re.M)
_DIFF_SOURCE = re.compile(r"^--- (\S+)", re.M)


def patch_targets(text: str) -> tuple[set[str], set[str]]:
    """Files a unified diff changes, and the subset it creates (``--- /dev/null``)."""
    touched: set[str] = set()
    added: set[str] = set()
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if not line.startswith("+++ ") or i == 0:
            continue
        m = _DIFF_TARGET.match(line)
        prev = _DIFF_SOURCE.match(lines[i - 1])
        if not m or m.group(1) == "/dev/null":
            continue
        rel = m.group(1)
        touched.add(rel)
        if prev and prev.group(1) == "/dev/null":
            added.add(rel)
    return touched, added


_KMOD_START = re.compile(r"^define KernelPackage/([\w.+-]+)\s*$")
# CONFIG_FOO, CONFIG_FOO=y, CONFIG_FOO=m@ge5.4 (OpenWrt's version condition after "@").
_KCONFIG_SYM = re.compile(r"\b(CONFIG_[A-Za-z0-9_]+)(?:=([^\s\@]+))?")
_KO_FILE = re.compile(r"\$\(LINUX_DIR\)/(\S+?)\.ko\b")


_CONFIG_TOKEN = re.compile(r"\bCONFIG_[A-Za-z0-9_]+")
_KERNEL_OPTION = re.compile(r"^\s*(?:menu)?config\s+KERNEL_([A-Za-z0-9_]+)", re.M)


def parse_kmods(text: str) -> dict[str, dict[str, Any]]:
    """OpenWrt kmod definitions: the kernel symbols each sets (KCONFIG) and its .ko files.

    A KCONFIG symbol without a value is set to ``m`` (release builds build every kmod as a
    module); one with a value is set to it.
    """
    out: dict[str, dict[str, Any]] = {}
    current: str | None = None
    field_name: str | None = None
    continuing = False  # the previous line ended with a backslash
    for raw in text.splitlines():
        line = raw.strip()
        m = _KMOD_START.match(line)
        if m:
            current = m.group(1)
            out[current] = {"kconfig": {}, "files": []}
            field_name = None
            continue
        if current is None:
            continue
        if line == "endef":
            current = None
            continue
        head = None if continuing else re.match(r"^([A-Z_]+)\s*[:+]?=", line)
        if head:
            field_name = head.group(1)
        if field_name == "KCONFIG":
            for sym, value in _KCONFIG_SYM.findall(line):
                out[current]["kconfig"][sym] = value or "m"
        elif field_name == "FILES":
            out[current]["files"] += [f + ".ko" for f in _KO_FILE.findall(line) if "$(" not in f]
        continuing = line.endswith("\\")
        if not continuing:
            field_name = None
    return out


def _walk_files(base: Path) -> Iterator[str]:
    if base.is_dir():
        for p in sorted(base.rglob("*")):
            if p.is_file() and not p.is_symlink():
                yield p.relative_to(base).as_posix()


def index_openwrt(owrt: Path, target: str, subtarget: str, series: str) -> dict[str, Any]:
    """What OpenWrt changes in the kernel and backports trees, and its kernel configs."""
    kernel_patch_dirs = [
        owrt / f"target/linux/generic/{kind}-{series}" for kind in ("backport", "pending", "hack")
    ] + [owrt / f"target/linux/{target}/patches-{series}"]
    kernel_files_dirs = [
        owrt / "target/linux/generic/files",
        owrt / f"target/linux/generic/files-{series}",
        owrt / f"target/linux/{target}/files",
        owrt / f"target/linux/{target}/files-{series}",
    ]
    touched: set[str] = set()
    added: set[str] = set()
    for d in kernel_patch_dirs:
        for rel in _walk_files(d):
            t, a = patch_targets((d / rel).read_text(errors="replace"))
            touched |= t
            added |= a
    for d in kernel_files_dirs:
        added |= set(_walk_files(d))
    bp_touched: set[str] = set()
    bp_added: set[str] = set()
    bp_dir = owrt / "package/kernel/mac80211/patches"
    for rel in _walk_files(bp_dir):
        t, a = patch_targets((bp_dir / rel).read_text(errors="replace"))
        bp_touched |= t
        bp_added |= a
    bp_added |= set(_walk_files(owrt / "package/kernel/mac80211/files"))
    kmods: dict[str, dict[str, Any]] = {}
    mentioned: set[str] = set()
    for rel in _walk_files(owrt / "package/kernel/linux/modules"):
        if rel.endswith(".mk"):
            text = (owrt / "package/kernel/linux/modules" / rel).read_text(errors="replace")
            kmods |= parse_kmods(text)
            mentioned |= set(_CONFIG_TOKEN.findall(text))
    # Kernel symbols OpenWrt's build sets in ways this index doesn't evaluate: its KERNEL_*
    # build options (config/Config-kernel.in), the netfilter kmod tables, kernel-defaults.mk,
    # and kmod lines whose KCONFIG comes from a make variable. The kernel tier treats them
    # as unknown.
    parsed = {sym for k in kmods.values() for sym in k["kconfig"]}
    build_symbols = mentioned - parsed
    ck = owrt / "config/Config-kernel.in"
    if ck.is_file():
        build_symbols |= {
            f"CONFIG_{name}" for name in _KERNEL_OPTION.findall(ck.read_text(errors="replace"))
        }
    for rel in ("include/netfilter.mk", "include/kernel-defaults.mk"):
        if (owrt / rel).is_file():
            build_symbols |= set(_CONFIG_TOKEN.findall((owrt / rel).read_text(errors="replace")))
    configs: dict[str, str] = {}
    for rel in (
        f"target/linux/generic/config-{series}",
        f"target/linux/{target}/config-{series}",
        f"target/linux/{target}/{subtarget}/config-{series}",
        f"target/linux/{target}/{subtarget}/config-default",
    ):
        if (owrt / rel).is_file():
            configs[rel] = (owrt / rel).read_text(errors="replace")
    return {
        "index_version": OPENWRT_INDEX_VERSION,
        "target": target,
        "subtarget": subtarget,
        "series": series,
        "configs": configs,
        "kernel_patched": sorted(touched),
        "kernel_added": sorted(added),
        "backports_patched": sorted(bp_touched),
        "backports_added": sorted(bp_added),
        "kmods": kmods,
        "build_symbols": sorted(build_symbols),
    }


# ---------------------------------------------------------------------- vulns.git

_CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}")


def parse_vulns_record(record: dict[str, Any]) -> tuple[str, dict[str, Any]] | None:
    """One kernel CNA record → ``(cve, {files, fixes, versions, default_status})``."""
    cve = str(record.get("cveMetadata", {}).get("cveId", ""))
    if not _CVE_ID.fullmatch(cve):
        return None
    files: set[str] = set()
    fixes: set[str] = set()
    versions: list[dict[str, str]] = []
    default = "unknown"
    for affected in record.get("containers", {}).get("cna", {}).get("affected", []) or []:
        if not isinstance(affected, dict):
            continue
        for f in affected.get("programFiles", []) or []:
            if isinstance(f, str) and f and ".." not in f.split("/"):
                files.add(f)
        if affected.get("defaultStatus"):
            default = str(affected["defaultStatus"])
        for v in affected.get("versions", []) or []:
            if not isinstance(v, dict):
                continue
            if v.get("versionType") == "git":
                fix = str(v.get("lessThan", ""))
                if re.fullmatch(r"[0-9a-f]{40}", fix):
                    fixes.add(fix)
            else:
                keep = ("version", "lessThan", "lessThanOrEqual", "status", "versionType")
                versions.append({k: str(v[k]) for k in keep if k in v})
    return cve, {
        "files": sorted(files),
        "fixes": sorted(fixes),
        "versions": versions,
        "default_status": default,
    }


def index_vulns(checkout: Path) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for path in sorted((checkout / "cve" / "published").rglob("CVE-*.json")):
        try:
            record = json.loads(path.read_text(errors="replace"))
        except ValueError:
            continue
        parsed = parse_vulns_record(record) if isinstance(record, dict) else None
        if parsed:
            out[parsed[0]] = parsed[1]
    return out


# ------------------------------------------------------------------ userland patches

_GH_COMMIT = re.compile(
    r"^/([\w.-]+)/([\w.-]+)/(?:pull/\d+/)?commits?/([0-9a-f]{7,40})(?:\.patch|\.diff)?/?$"
)
_GL_COMMIT = re.compile(r"^(/.+?)/-/commit/([0-9a-f]{7,40})(?:\.patch|\.diff)?/?$")
_CGIT_COMMIT = re.compile(r"^(/.*?)/(?:commit|patch)/(?:[^?]*)$")
_SHA = re.compile(r"^[0-9a-f]{7,40}$")


def patch_url(url: str) -> str | None:  # noqa: PLR0911 - one return per URL form
    """The raw-diff URL of a commit or patch reference, or ``None`` when it isn't one."""
    url = url.strip()
    if url.startswith("http://"):
        url = "https://" + url[len("http://") :]
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme != "https" or not parts.hostname:
        return None
    host = parts.hostname.lower()
    path = parts.path
    query = unquote(parts.query)
    if host == "github.com":
        m = _GH_COMMIT.match(path)
        if m:
            return f"https://github.com/{m.group(1)}/{m.group(2)}/commit/{m.group(3)}.patch"
        return None
    m = _GL_COMMIT.match(path)
    if m:
        return f"https://{host}{m.group(1)}/-/commit/{m.group(2)}.patch"
    params = dict(p.split("=", 1) for p in re.split(r"[;&]", query) if "=" in p)
    if params.get("a") in {"commit", "commitdiff", "patch"} and _SHA.match(params.get("h", "")):
        keep = {k: v for k, v in params.items() if k in {"p", "h"}}
        q = ";".join(f"{k}={v}" for k, v in sorted(keep.items(), key=lambda kv: kv[0] != "p"))
        return f"https://{host}{path}?{q};a=commitdiff_plain"
    m = _CGIT_COMMIT.match(path)
    if m and _SHA.match(params.get("id", "")):
        return f"https://{host}{m.group(1)}/patch/?id={params['id']}"
    if host == "patchwork.ozlabs.org" and "/patch/" in path:
        return f"https://{host}{path.rstrip('/')}/mbox/"
    if path.endswith((".patch", ".diff")) and not query:
        return f"https://{host}{path}"
    return None


def url_key(url: str) -> str:
    return hashlib.sha256(url.encode()).hexdigest()[:32]


def nvd_references(feeds: Iterable[Path], cves: set[str]) -> dict[str, list[str]]:
    """Reference URLs of ``cves`` from the local NVD feed mirror (streamed)."""
    out: dict[str, list[str]] = {}
    for path in feeds:
        with gzip.open(path, "rb") as fh:
            for item in ijson.items(fh, "vulnerabilities.item"):
                cve = item.get("cve", {})
                if cve.get("id") in cves:
                    urls = [str(r.get("url", "")) for r in cve.get("references", []) or []]
                    out[cve["id"]] = sorted({u for u in urls if u})
    return out


def fetch_patch(url: str, root: Path, opener: Opener) -> dict[str, Any]:
    """Fetch one diff into ``patches/`` unless cached; returns its index entry."""
    path = root / "patches" / f"{url_key(url)}.patch"
    if path.is_file():
        return {"file": path.name, "sha256": sha256_file(path), "size": path.stat().st_size}
    path.parent.mkdir(parents=True, exist_ok=True)
    part = path.with_name(path.name + ".part")
    try:
        with opener(url) as response, part.open("wb") as fh:
            digest, size = copy_hashing(response, fh, PATCH_MAX)
    except (OSError, IntakeError, SizeLimitError) as exc:
        part.unlink(missing_ok=True)
        message = exc.message if isinstance(exc, IntakeError) else str(exc)
        return {"error": message[:300]}
    head = part.read_bytes()[:65536]
    if b"\n+++ " not in head and not head.startswith(b"+++ ") and b"diff --git" not in head:
        part.unlink(missing_ok=True)
        return {"error": "not a diff"}
    part.replace(path)
    return {"file": path.name, "sha256": digest, "size": size}


# ---------------------------------------------------------------------------- sync


@dataclass(frozen=True)
class Want:
    """What one job needs (built from its components and CVEs by the caller)."""

    openwrt_version: str | None = None  # "19.07.10"
    board: str | None = None  # "ath79/generic"
    kernel_version: str | None = None  # "4.14.275"
    userland_cves: frozenset[str] = frozenset()


@dataclass
class SyncReport:
    done: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def openwrt_index_path(root: Path, version: str) -> Path:
    return root / "openwrt" / f"v{version}.json"


def fetch_wordlists(root: Path, opener: Opener, manifest: Manifest, report: SyncReport) -> None:
    """Fetch the pinned password wordlists into ``root/wordlists`` (ADR 0010)."""
    dest_dir = root / "wordlists"
    for wl in WORDLISTS:
        dest = dest_dir / wl["name"]
        key = f"wordlist:{wl['name']}"
        if dest.is_file() and manifest.items.get(key, {}).get("sha256") == wl["sha256"]:
            continue
        try:
            digest, size = download(wl["url"], dest, wl["sha256"], WORDLIST_MAX, opener)
        except RefDataError as exc:
            report.warnings.append(f"wordlist {wl['name']}: {exc}")
            continue
        manifest.record(
            key,
            url=wl["url"],
            ref=wl["ref"],
            commit=wl["commit"],
            sha256=digest,
            size=size,
            file=f"wordlists/{wl['name']}",
        )
        report.done.append(f"wordlist {wl['name']} ({size} bytes)")


def sync(  # noqa: PLR0912, PLR0915, PLR0913 - one linear recipe
    root: Path,
    wants: Iterable[Want],
    *,
    nvd_feeds: Iterable[Path],
    unblob_image: str,
    tarball_opener: Opener | None = None,
    patch_opener: Opener | None = None,
    wordlist_opener: Opener | None = None,
    runner: Runner = run_git,
    with_vulns: bool = True,
) -> SyncReport:
    root.mkdir(parents=True, exist_ok=True)
    manifest = Manifest.load(root)
    report = SyncReport()
    wants = list(wants)
    tar_open = tarball_opener or make_opener(TARBALL_HOSTS)
    fetch_wordlists(root, wordlist_opener or make_opener(WORDLIST_HOSTS), manifest, report)
    for want in wants:
        if not (want.openwrt_version and want.board and "/" in want.board):
            continue
        tag = f"v{want.openwrt_version}"
        target, subtarget = want.board.split("/", 1)
        checkout = root / "openwrt" / tag
        try:
            series = ".".join((want.kernel_version or "").split(".")[:2])
            if not series:
                raise RefDataError("no kernel version")
            commit = sparse_clone(OPENWRT_GIT, checkout, openwrt_patterns(target), tag, runner)
            index = index_openwrt(checkout, target, subtarget, series)
            index |= {"tag": tag, "commit": commit, "kernel_version": want.kernel_version}
            sources: list[Source] = []
            try:
                sources.append(kernel_source(checkout, want.kernel_version or ""))
            except RefDataError as exc:
                report.warnings.append(f"{tag}: {exc}")
            try:
                sources.append(backports_source(checkout))
            except RefDataError as exc:
                report.warnings.append(f"{tag}: {exc}")
            for src in sources:
                tree = ensure_tree(root, src, manifest, tar_open, unblob_image)
                index[f"{src.name}_tree"] = str(tree.relative_to(root))
                index[f"{src.name}_version"] = src.version
                report.done.append(f"{tag}: {src.key}")
            path = openwrt_index_path(root, want.openwrt_version)
            path.write_text(json.dumps(index, sort_keys=True) + "\n")
            manifest.record(
                f"openwrt:{tag}:{want.board}",
                url=OPENWRT_GIT,
                ref=tag,
                commit=commit,
                index=str(path.relative_to(root)),
            )
            report.done.append(f"{tag}: OpenWrt {commit[:12]} ({want.board})")
        except RefDataError as exc:
            report.warnings.append(f"{tag}: {exc}")

    if with_vulns and any(w.kernel_version for w in wants):
        checkout = root / "vulns"
        try:
            commit = sparse_clone(VULNS_GIT, checkout, ["/cve/published/**/*.json"], None, runner)
            index_path = root / "vulns-index.json.gz"
            old = manifest.items.get("vulns", {})
            if old.get("commit") != commit or not index_path.is_file():
                vindex = index_vulns(checkout)
                write_json_gz(index_path, {"commit": commit, "cves": vindex})
                manifest.record(
                    "vulns",
                    url=VULNS_GIT,
                    commit=commit,
                    cves=len(vindex),
                    index=index_path.name,
                )
            report.done.append(f"vulns.git {commit[:12]}")
        except RefDataError as exc:
            report.warnings.append(f"vulns.git: {exc}")

    cves = set().union(*(w.userland_cves for w in wants)) if wants else set()
    if cves:
        refs_path = root / "nvd-refs.json"
        refs: dict[str, list[str]] = {}
        if refs_path.is_file():
            refs = json.loads(refs_path.read_text())
        missing = cves - set(refs)
        feeds = sorted(nvd_feeds)
        if missing and feeds:
            found = nvd_references(feeds, missing)
            refs |= {c: found.get(c, []) for c in missing}
            refs_path.write_text(json.dumps(refs, indent=1, sort_keys=True) + "\n")
            manifest.record(
                "nvd-refs",
                feeds=[{"file": f.name, "sha256": sha256_file(f)} for f in feeds],
                cves=len(refs),
            )
        elif missing:
            report.warnings.append("no NVD feeds on disk: run `make nvd-sync` first")
        p_open = patch_opener or make_opener(PATCH_HOSTS)
        pindex_path = root / "patches" / "index.json"
        pindex: dict[str, dict[str, Any]] = {}
        if pindex_path.is_file():
            pindex = json.loads(pindex_path.read_text())
        fetched = failed = 0
        wanted: set[str] = set()
        for cve in sorted(cves):
            urls = sorted({u for u in map(patch_url, refs.get(cve, [])) if u})
            for url in urls[:PATCHES_PER_CVE]:
                wanted.add(url)
                if url in pindex and "file" in pindex[url]:
                    continue
                host = (urlsplit(url).hostname or "").lower()
                if host not in PATCH_HOSTS:
                    entry: dict[str, Any] = {"error": f"host {host} not on the patch allowlist"}
                else:
                    entry = fetch_patch(url, root, p_open)
                pindex[url] = entry | {"fetched": _now()}
                fetched += "file" in entry
                failed += "error" in entry
        # Entries no recorded CVE leads to any more (an older normalisation) are dropped.
        for urls_of in refs.values():
            wanted |= {u for u in map(patch_url, urls_of) if u}
        pindex = {u: e for u, e in pindex.items() if u in wanted}
        pindex_path.parent.mkdir(parents=True, exist_ok=True)
        pindex_path.write_text(json.dumps(pindex, indent=1, sort_keys=True) + "\n")
        manifest.record(
            "patches",
            index="patches/index.json",
            ok=sum("file" in e for e in pindex.values()),
            failed=sum("error" in e for e in pindex.values()),
        )
        report.done.append(f"patches: {fetched} fetched, {failed} failed this run")
    return report


KERNEL_COMPONENTS = frozenset({"linux", "linux-backports"})
VERSION_MATCHED = frozenset({"exact", "in_range"})
_OPENWRT_VERSION = re.compile(r"\d{2}\.\d{2}\.\d{1,3}")


def want_for_job(components: Iterable[Any], matches: Iterable[Any]) -> Want:
    """What a job needs, from its components (Phase 2) and CVE matches (Phase 3)."""
    by_name = {c.name: c for c in components}
    owrt = by_name.get("openwrt")
    linux = by_name.get("linux")
    version = owrt.version if owrt and owrt.version else None
    if version and not _OPENWRT_VERSION.fullmatch(version):
        version = None  # snapshots and vendor strings have no release tag
    return Want(
        openwrt_version=version,
        board=owrt.properties.get("firmsift:board") if owrt else None,
        kernel_version=linux.version if linux else None,
        userland_cves=frozenset(
            m.cve_id
            for m in matches
            if m.match_kind in VERSION_MATCHED and m.component not in KERNEL_COMPONENTS
        ),
    )
