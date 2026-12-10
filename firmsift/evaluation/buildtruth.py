"""Build truth (ADR 0009): which kernel source files a release's real build compiled.

The reachability filter *reconstructs* each image's kernel build from OpenWrt's published
config files (ADR 0008). To measure it, evaluation needs the build itself. OpenWrt publishes
two artefacts of the real build next to each release:

- ``kernel-debug.tar.zst`` (21.02 and later): the ``vmlinux`` and every ``.ko`` with DWARF
  debug information. Each DWARF compile unit names one source file that was compiled, so
  the compile-unit list of ``vmlinux`` is the exact set of built-in files, and each
  module's list is the set of files in that module. This is **DWARF truth**, independent of
  FirmSift's configuration model and of its Kbuild evaluator.
- The SDK (19.07.10, which has no kernel-debug): it carries the kernel's real ``.config``
  and ``Module.symvers``. Built-in status then still goes through FirmSift's Kbuild
  evaluator, so this **config truth** is independent of the reconstructed configuration
  but not of the evaluator. The report labels each image's truth kind.

Artefacts are listed with their published SHA-256 in ``eval/corpus/buildtruth.csv`` and
fetched over HTTPS from ``downloads.openwrt.org`` only, size-capped and hash-checked. They
are build output, treated like firmware: the kernel-debug tarball is unpacked by ``tar`` in
the pinned unblob image into a Docker volume, and ``readelf`` (binutils, in the pinned
Ghidra image) reads it there, with no network and the volume read-only. Nothing from the
tarball is executed. The SDK tarball is read as a stream on the host, like the kernel
source tarballs in ``refdata``, and only two small text members are kept. Only the derived
index is kept (``refdata/buildtruth/<release>.json.gz``); tarballs and volumes are deleted.
"""

from __future__ import annotations

import csv
import logging
import posixpath
import re
import tarfile
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any

from firmsift.intake.fetch import make_opener
from firmsift.reachability.refdata import (
    Manifest,
    Opener,
    RefDataError,
    download,
    read_json_gz,
    write_json_gz,
)
from firmsift.unpack.sandbox import (
    Mount,
    SandboxSpec,
    run_sandboxed,
    volume_create,
    volume_remove,
)

log = logging.getLogger("firmsift.buildtruth")

REPO_ROOT = Path(__file__).resolve().parents[2]
BUILDTRUTH_CSV = REPO_ROOT / "eval" / "corpus" / "buildtruth.csv"
HOSTS = frozenset({"downloads.openwrt.org"})
INDEX_VERSION = 1
MAX_DOWNLOAD = 160 << 20
MAX_MEMBER = 4 << 20
EXTRACT_TIMEOUT_S = 900
READELF_TIMEOUT_S = 1800
OUT = "/data/output"  # owned by the unblob image's user, so a new volume is writable there


@dataclass(frozen=True)
class Artefact:
    release: str
    kind: str  # "kernel-debug" or "sdk"
    url: str
    sha256: str
    size: int
    hash_source: str


def load_artefacts(path: Path = BUILDTRUTH_CSV) -> dict[str, Artefact]:
    out: dict[str, Artefact] = {}
    with path.open(newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            a = Artefact(
                release=row["release"],
                kind=row["kind"],
                url=row["url"],
                sha256=row["sha256"].lower(),
                size=int(row["size"]),
                hash_source=row["hash_source"],
            )
            if a.kind not in ("kernel-debug", "sdk"):
                raise RefDataError(f"{a.release}: unknown build-truth kind {a.kind!r}")
            if not a.url.startswith("https://downloads.openwrt.org/"):
                raise RefDataError(f"{a.release}: build truth must come from downloads.openwrt.org")
            if not re.fullmatch(r"[0-9a-f]{64}", a.sha256):
                raise RefDataError(f"{a.release}: sha256 must be 64 hex characters")
            out[a.release] = a
    return out


def index_path(root: Path, release: str) -> Path:
    return root / "buildtruth" / f"{release}.json.gz"


def load_index(root: Path, release: str) -> dict[str, Any] | None:
    path = index_path(root, release)
    if not path.is_file():
        return None
    data: dict[str, Any] = read_json_gz(path)
    return data if data.get("index_version") == INDEX_VERSION else None


# ----------------------------------------------------------------- readelf parsing

_FILE = re.compile(r"^File: (.+)$")
_DIE = re.compile(r"^\s*<(\d+)><[0-9a-f]+>: Abbrev Number: \d+ \((DW_TAG_\w+)\)")
_ATTR = re.compile(r"^\s*<[0-9a-f]+>\s+(DW_AT_\w+)\s*:\s*(.*)$")
# DWARF 4/5 string forms: "(indirect string, offset: 0x1): x", "(strx1) (offset: 0x2): x".
_FORM = re.compile(r"^(?:\([^)]*\)\s*)+:\s*")
_BANNER = re.compile(r"^BANNER (.+): (Linux version .+)$")
# The trailing "/" is a lookahead so that nested roots (OpenWrt builds backports inside the
# kernel's build directory: …/linux-5.10.176/backports-5.10.168-1/…) both match.
_VERSIONED_ROOT = re.compile(r"/(linux|backports)-(\d[\w.\-+]*)(?=/)")


def _attr_value(raw: str) -> str:
    value = _FORM.sub("", raw.strip(), count=1)
    return value.strip()


def parse_readelf(text: str) -> tuple[dict[str, list[tuple[str, str]]], dict[str, str]]:
    """``readelf --debug-dump=info --dwarf-depth=1`` output, one ``File:`` header per file.

    Returns ``{file: [(name, comp_dir) of each compile unit]}`` and ``{file: banner}`` from
    the ``BANNER <file>: Linux version …`` lines the extraction script adds.
    """
    units: dict[str, list[tuple[str, str]]] = {}
    banners: dict[str, str] = {}
    current: str | None = None
    in_cu = False
    name = comp_dir = ""

    def flush() -> None:
        if current is not None and in_cu and name:
            units.setdefault(current, []).append((name, comp_dir))

    for line in text.splitlines():
        if m := _BANNER.match(line):
            banners[m.group(1)] = m.group(2).strip()
            continue
        if m := _FILE.match(line):
            flush()
            current, in_cu, name, comp_dir = m.group(1).strip(), False, "", ""
            units.setdefault(current, [])
            continue
        if m := _DIE.match(line):
            flush()
            in_cu = m.group(1) == "0" and m.group(2) in (
                "DW_TAG_compile_unit",
                "DW_TAG_partial_unit",
            )
            name = comp_dir = ""
            continue
        if in_cu and (m := _ATTR.match(line)):
            if m.group(1) == "DW_AT_name":
                name = _attr_value(m.group(2))
            elif m.group(1) == "DW_AT_comp_dir":
                comp_dir = _attr_value(m.group(2))
    flush()
    return units, banners


def tree_path(name: str, comp_dir: str) -> tuple[str, str] | None:
    """A compile unit's source as ``(tree, path relative to that tree)``.

    ``tree`` is ``linux`` or ``backports``, from the versioned source directory the build
    ran in (``…/linux-6.6.144/``, ``…/backports-6.12.96/``). Units from elsewhere (the
    toolchain's own objects, generated files outside a tree) give ``None``.
    """
    full = name if name.startswith("/") else posixpath.join(comp_dir, name)
    full = posixpath.normpath(full)
    matches = list(_VERSIONED_ROOT.finditer(full + "/"))
    if not matches:
        return None
    last = matches[-1]
    rel = (full + "/")[last.end() + 1 :].rstrip("/")
    if not rel or rel.startswith("../"):
        return None
    return last.group(1), rel


def module_name(path: str) -> str:
    return posixpath.basename(path)[: -len(".ko")].replace("-", "_")


def build_dwarf_index(
    units: dict[str, list[tuple[str, str]]], banners: dict[str, str]
) -> dict[str, Any]:
    builtin: set[str] = set()
    modules: dict[str, dict[str, Any]] = {}
    vmlinux = [f for f in units if posixpath.basename(f).startswith("vmlinux")]
    if len(vmlinux) != 1:
        raise RefDataError(f"expected one vmlinux in kernel-debug, found {len(vmlinux)}")
    unplaced = 0
    for f, cus in sorted(units.items()):
        placed = [p for p in (tree_path(n, d) for n, d in cus) if p is not None]
        unplaced += len(cus) - len(placed)
        if f in vmlinux:
            builtin.update(rel for tree, rel in placed if tree == "linux")
            continue
        if not f.endswith(".ko"):
            continue
        # Linux 6.12+ links the kernel's scripts/module-common.c into every module,
        # backports ones included: a build helper, not the module's own code.
        placed = [(t, rel) for t, rel in placed if not rel.startswith("scripts/")]
        trees = sorted({tree for tree, _ in placed})
        modules[module_name(f)] = {
            "file": f.split("/", 2)[-1] if f.startswith("/in/") else f,
            "tree": trees[0] if len(trees) == 1 else ("mixed" if trees else "none"),
            "files": sorted({rel for _, rel in placed}),
        }
    if not builtin:
        raise RefDataError("vmlinux has no DWARF compile units under a linux-<version>/ tree")
    return {
        "index_version": INDEX_VERSION,
        "kind": "dwarf",
        "banner": banners.get(vmlinux[0], ""),
        "builtin": sorted(builtin),
        "modules": dict(sorted(modules.items())),
        "unplaced_units": unplaced,
    }


# ------------------------------------------------------------------- SDK (.config)

_SDK_LINUX = re.compile(r"(?:^|/)build_dir/target-[^/]+/linux-[^/]+/linux-(\d[\w.\-]*)/([^/]+)$")
_CONFIG_LINE = re.compile(r"^(CONFIG_\w+)=(.*)$")
_NOT_SET = re.compile(r"^# (CONFIG_\w+) is not set$")


def parse_kernel_config(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in text.splitlines():
        if m := _CONFIG_LINE.match(line):
            values[m.group(1)] = m.group(2).strip().strip('"')
        elif m := _NOT_SET.match(line):
            values[m.group(1)] = "n"
    return values


def parse_symvers(text: str) -> dict[str, str]:
    """``Module.symvers``: ``crc symbol module export_type [namespace]`` → {symbol: module}."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) >= 3 and parts[1]:
            out[parts[1]] = parts[2]
    return out


def read_sdk_stream(stream: IO[bytes]) -> dict[str, Any]:
    """Keep only the kernel's ``.config`` and ``Module.symvers`` from an SDK tarball."""
    kept: dict[str, str] = {}
    version = ""
    with tarfile.open(fileobj=stream, mode="r|xz") as tar:
        for member in tar:
            m = _SDK_LINUX.search(member.name)
            if not m or not member.isfile() or m.group(2) not in (".config", "Module.symvers"):
                continue
            if member.size > MAX_MEMBER:
                raise RefDataError(f"{member.name}: {member.size} bytes is over the cap")
            fh = tar.extractfile(member)
            if fh is None:
                continue
            kept[m.group(2)] = fh.read(MAX_MEMBER).decode("utf-8", "replace")
            version = m.group(1)
    if ".config" not in kept:
        raise RefDataError("the SDK has no kernel .config under build_dir/target-*/linux-*/")
    return {
        "index_version": INDEX_VERSION,
        "kind": "config",
        "linux_version": version,
        "config": parse_kernel_config(kept[".config"]),
        "symvers": parse_symvers(kept.get("Module.symvers", "")),
    }


# ------------------------------------------------------------- kernel-debug (DWARF)

# Unpack with tar into the volume (no owner/permission restore), then make sure nothing in
# it is a link out of the tree. Runs in the unblob image as its unprivileged user.
EXTRACT_SCRIPT = (
    "set -e; mkdir -p /data/output/x; "
    "zstd -dc /in/kernel-debug.tar.zst | "
    "tar -x -C /data/output/x --no-same-owner --no-same-permissions; "
    "find /data/output/x -type l -delete"
)
# One "File:" header per ELF file, then readelf's compile units, then the kernel banner.
READELF_SCRIPT = (
    "set -e; cd /in/x; "
    "find . -type f \\( -name 'vmlinux*' -o -name '*.ko' \\) | LC_ALL=C sort | "
    "while IFS= read -r f; do "
    'case "$f" in *.ko|*/vmlinux|*/vmlinux.debug|*/vmlinux.elf) ;; *) continue ;; esac; '
    'echo "File: $f"; readelf --debug-dump=info --dwarf-depth=1 "$f" 2>/dev/null || true; '
    'case "$f" in */vmlinux*) b=$(grep -a -m1 -o "Linux version [ -~]*" "$f" || true); '
    'echo "BANNER $f: $b" ;; esac; '
    "done"
)


def extract_spec(volume: str, tarball: Path, unblob_image: str) -> SandboxSpec:
    return SandboxSpec(
        image=unblob_image,
        name=f"{volume}-x",
        entrypoint="sh",
        command=["-c", EXTRACT_SCRIPT],
        mounts=[
            Mount("bind", str(tarball), "/in/kernel-debug.tar.zst", readonly=True),
            Mount("volume", volume, OUT, readonly=False),
        ],
        labels={"firmsift.buildtruth": volume},
        memory="1g",
        cpus="2",
        pids_limit=32,
    )


def readelf_spec(volume: str, ghidra_image: str) -> SandboxSpec:
    return SandboxSpec(
        image=ghidra_image,
        name=f"{volume}-r",
        entrypoint="sh",
        command=["-c", READELF_SCRIPT],
        mounts=[Mount("volume", volume, "/in", readonly=True)],
        labels={"firmsift.buildtruth": volume},
        memory="2g",
        cpus="2",
        pids_limit=64,
    )


def dwarf_index(
    tarball: Path, release: str, unblob_image: str, ghidra_image: str
) -> dict[str, Any]:
    volume = f"firmsift-buildtruth-{release.replace('.', '-')}"
    volume_remove(volume)
    volume_create(volume, {"firmsift.buildtruth": release})
    try:
        x = run_sandboxed(extract_spec(volume, tarball, unblob_image), EXTRACT_TIMEOUT_S)
        if not x.ok:
            raise RefDataError(f"extracting kernel-debug failed: {x.stderr_tail[-400:]}")
        r = run_sandboxed(readelf_spec(volume, ghidra_image), READELF_TIMEOUT_S)
        if not r.ok:
            raise RefDataError(f"readelf failed: {r.stderr_tail[-400:]}")
        units, banners = parse_readelf(r.stdout.decode("utf-8", "replace"))
    finally:
        volume_remove(volume)
    return build_dwarf_index(units, banners)


# ---------------------------------------------------------------------- entry point


def ensure(
    root: Path,
    artefact: Artefact,
    manifest: Manifest,
    unblob_image: str,
    ghidra_image: str,
    opener: Opener | None = None,
) -> Path:
    """Download, verify, index and delete one artefact, unless its index already exists."""
    out = index_path(root, artefact.release)
    if load_index(root, artefact.release) is not None:
        return out
    tarball = root / "downloads" / artefact.url.rsplit("/", 1)[-1]
    log.info("downloading %s", artefact.url)
    digest, size = download(
        artefact.url, tarball, artefact.sha256, MAX_DOWNLOAD, opener or make_opener(HOSTS)
    )
    if size != artefact.size:
        tarball.unlink(missing_ok=True)
        raise RefDataError(f"{artefact.url}: {size} bytes, expected {artefact.size}")
    try:
        if artefact.kind == "sdk":
            with tarball.open("rb") as fh:
                index = read_sdk_stream(fh)
        else:
            index = dwarf_index(tarball, artefact.release, unblob_image, ghidra_image)
    finally:
        tarball.unlink(missing_ok=True)
    index |= {"release": artefact.release, "url": artefact.url, "sha256": digest}
    write_json_gz(out, index)
    manifest.record(
        f"buildtruth:{artefact.release}",
        url=artefact.url,
        sha256=digest,
        size=size,
        hash_from=artefact.hash_source,
        kind=index["kind"],
        index=str(out.relative_to(root)),
        tarball_deleted=True,
    )
    return out


def summary(index: dict[str, Any]) -> dict[str, Any]:
    """Counts for the report."""
    if index.get("kind") == "dwarf":
        mods: Iterable[dict[str, Any]] = index.get("modules", {}).values()
        mods = list(mods)
        return {
            "kind": "dwarf",
            "banner": index.get("banner", ""),
            "builtin_files": len(index.get("builtin", [])),
            "modules": len(mods),
            "backports_modules": sum(1 for m in mods if m.get("tree") == "backports"),
            "unplaced_units": index.get("unplaced_units", 0),
        }
    return {
        "kind": "config",
        "linux_version": index.get("linux_version", ""),
        "config_symbols": len(index.get("config", {})),
        "symvers": len(index.get("symvers", {})),
    }
