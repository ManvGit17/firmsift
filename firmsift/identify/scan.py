"""Collect component-identification evidence from an extracted firmware tree.

This file runs **inside the sandbox container** (``python3 -I``, read-only volume, no
network), like ``firmsift/unpack/walk.py``, so it uses the standard library only and must
work on Python 3.12-3.14. It reports *evidence*; turning evidence into components, CPEs
and confidence happens on the host (``firmsift.identify.resolve``).

What it reads, per root filesystem:
- ``usr/lib/os-release`` (or a regular ``etc/os-release``) and ``etc/openwrt_release``;
- the opkg database (``usr/lib/opkg/status`` + ``info/<pkg>.control`` / ``.list``), the
  apk one (``lib/apk/db/installed``, OpenWrt 25.12 and later) or the dpkg one
  (``var/lib/dpkg/status`` + ``info/<pkg>.list``);
- the version directories under ``lib/modules``.
And over the whole tree: version banners ("signatures") in ELF files inside a root
filesystem and in any regular file outside one (kernel images live there).

Rules, because the tree is attacker-controlled:
- ``lstat`` only; symlinks are never followed (``O_NOFOLLOW``); special files are skipped.
- Every read is bounded; package names are validated before they become path components.
- The signature patterns have no nested or unbounded quantifiers.
- Nothing found here is executed or imported. Text is decoded for display only.

Output: one JSON document on stdout (see ``firmsift.schemas.IdentifyOutput``).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from typing import Any

DB_LIMIT = 8 << 20  # a status database
META_LIMIT = 64 << 10  # one control file, os-release
LIST_LIMIT = 2 << 20  # one .list file
SIG_FILE_LIMIT = 64 << 20
SIG_TOTAL_LIMIT = 1 << 30
OUTSIDE_MIN_BYTES = 64 << 10  # non-ELF files outside a rootfs: only blobs this big
MAX_ENTRIES = 200_000
MAX_PACKAGES = 5000
MAX_FILES_PER_PACKAGE = 5000
MAX_FIELD = 2048
MAX_LOCATIONS = 20
MAX_MODULE_DIRS = 16
ROOTFS_MARKERS = (b"etc", (b"bin", b"sbin"), (b"lib", b"usr"))

PACKAGE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._-]{0,127}$")
ARCH_NAME = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
VERSION_DIR = re.compile(r"^\d+\.\d+(?:\.\d+)?[A-Za-z0-9.+_-]{0,64}$")

# (component key, pattern with one group: the version). Bounded, no nested quantifiers.
SIGNATURES: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    ("busybox", re.compile(rb"BusyBox v(\d{1,2}\.\d{1,3}(?:\.\d{1,3})?)")),
    ("hostapd", re.compile(rb"hostapd v(\d{1,2}\.\d{1,3}(?:\.\d{1,3})?(?:-devel)?)")),
    (
        "wpa_supplicant",
        re.compile(rb"wpa_supplicant v(\d{1,2}\.\d{1,3}(?:\.\d{1,3})?(?:-devel)?)"),
    ),
    ("lua", re.compile(rb"Lua (5\.\d\.\d{1,2})\b")),
    ("dropbear", re.compile(rb"SSH-2\.0-dropbear_(\d{4}\.\d{1,3})")),
    ("dnsmasq", re.compile(rb"dnsmasq-(\d\.\d{1,3}(?:\.\d{1,3})?)\b")),
    (
        "openssl",
        re.compile(rb"OpenSSL (\d\.\d{1,2}\.\d{1,2}[a-z]{0,2}) {1,2}\d{1,2} [A-Z][a-z]{2} "),
    ),
    ("mbedtls", re.compile(rb"[Mm]bed ?TLS (\d\.\d{1,2}\.\d{1,2})\b")),
    ("curl", re.compile(rb"libcurl/(\d{1,2}\.\d{1,3}\.\d{1,3})\b")),
    ("zlib", re.compile(rb"(?:in|de)flate (\d\.\d{1,2}\.\d{1,2}(?:\.\d{1,2})?) Copyright")),
    ("linux", re.compile(rb"Linux version (\d\.\d{1,2}\.\d{1,3})[ \-+]")),
    ("linux-vermagic", re.compile(rb"vermagic=(\d\.\d{1,2}\.\d{1,3})[ \-+]")),
    ("gcc", re.compile(rb"GCC: \([^)\x00\n]{0,80}\) (\d{1,2}\.\d{1,2}\.\d{1,2})")),
)
MAX_MATCH_TEXT = 120


def show(raw: bytes) -> str:
    """Display form of firmware-supplied bytes. Not reversible; never used to open files."""
    return raw.decode("utf-8", "backslashreplace")


def is_rootfs(children: set[bytes]) -> bool:
    etc, bins, libs = ROOTFS_MARKERS
    return etc in children and any(b in children for b in bins) and any(x in children for x in libs)


def read_regular(path: bytes, limit: int) -> bytes | None:
    """Read at most ``limit`` bytes of a regular file; ``None`` if it is not one."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        chunks = []
        remaining = limit
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 1 << 20))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(fd)


def is_dir_nofollow(path: bytes) -> bool:
    try:
        return stat.S_ISDIR(os.lstat(path).st_mode)
    except OSError:
        return False


def clip(text: str) -> str:
    return text[:MAX_FIELD]


# --- metadata files -------------------------------------------------------------------


def parse_env_file(raw: bytes) -> dict[str, str]:
    """``KEY="value"`` lines (os-release, openwrt_release). Values are never evaluated."""
    out: dict[str, str] = {}
    for line in raw.splitlines()[:200]:
        text = show(line).strip()
        if not text or text.startswith("#") or "=" not in text:
            continue
        key, value = text.split("=", 1)
        key = key.strip()
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", key):
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        out[key] = clip(value)
    return out


def parse_stanzas(raw: bytes, limit: int = MAX_PACKAGES) -> list[dict[str, str]]:
    """Debian-control style stanzas: ``Key: value`` with space-indented continuations."""
    stanzas: list[dict[str, str]] = []
    current: dict[str, str] = {}
    last: str | None = None
    for line in raw.split(b"\n"):
        if not line.strip():
            if current:
                stanzas.append(current)
                if len(stanzas) >= limit:
                    return stanzas
            current, last = {}, None
            continue
        text = show(line.rstrip(b"\r"))
        if text[:1] in (" ", "\t"):
            if last is not None and len(current[last]) < MAX_FIELD:
                current[last] = clip(current[last] + "\n" + text.strip())
            continue
        if ":" not in text:
            continue
        key, value = text.split(":", 1)
        key = key.strip()
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{0,63}", key):
            last = None
            continue
        current[key] = clip(value.strip())
        last = key
    if current:
        stanzas.append(current)
    return stanzas[:limit]


def parse_list(raw: bytes) -> tuple[list[str], bool]:
    """A package's file list. Returns rootfs-relative paths and whether it was truncated."""
    files: list[str] = []
    for line in raw.split(b"\n"):
        entry = line.strip().split(b"\t", 1)[0]  # opkg lists may carry "\t<mode>"
        if not entry.startswith(b"/") or entry in (b"/", b"/."):
            continue
        files.append(show(entry.lstrip(b"/"))[:1024])
        if len(files) >= MAX_FILES_PER_PACKAGE:
            return files, True
    return files, False


def split_list_field(value: str | None) -> list[str]:
    if not value:
        return []
    names = []
    for part in value.split(","):
        name = part.strip().split(" ", 1)[0]
        if name:
            names.append(name[:128])
    return names[:64]


def opkg_packages(rootfs: bytes, notes: list[str]) -> list[dict[str, Any]] | None:
    status = read_regular(os.path.join(rootfs, b"usr/lib/opkg/status"), DB_LIMIT + 1)
    if status is None:
        return None
    if len(status) > DB_LIMIT:
        notes.append("opkg status database larger than the read limit; truncated")
        status = status[:DB_LIMIT]
    info = os.path.join(rootfs, b"usr/lib/opkg/info")
    packages = []
    for entry in parse_stanzas(status):
        state = entry.get("Status", "")
        if "installed" not in state.split() or "not-installed" in state:
            continue
        name = entry.get("Package", "")
        if not PACKAGE_NAME.match(name):
            notes.append(f"skipped an opkg entry with an invalid package name: {name[:80]!r}")
            continue
        control: dict[str, str] = {}
        raw = read_regular(os.path.join(info, os.fsencode(name) + b".control"), META_LIMIT)
        if raw is not None:
            stanzas = parse_stanzas(raw, 1)
            control = stanzas[0] if stanzas else {}
        listing = read_regular(os.path.join(info, os.fsencode(name) + b".list"), LIST_LIMIT)
        files, truncated = parse_list(listing) if listing is not None else ([], False)

        def field(key: str, _c: dict[str, str] = control, _e: dict[str, str] = entry) -> str | None:
            return _e.get(key) or _c.get(key) or None

        packages.append(
            {
                "manager": "opkg",
                "name": name,
                "version": entry.get("Version") or control.get("Version") or "",
                "architecture": field("Architecture"),
                "source": control.get("Source") or None,
                "source_name": control.get("SourceName") or None,
                "license": control.get("License") or None,
                "cpe_id": control.get("CPE-ID") or None,
                "provides": split_list_field(field("Provides")),
                "files": files,
                "files_truncated": truncated,
            }
        )
    return packages


def parse_apk_installed(raw: bytes, notes: list[str]) -> list[dict[str, Any]]:
    """apk's text database: one stanza per package, ``K:value`` lines, blank-line separated.

    Keys used: ``P`` name, ``V`` version, ``A`` arch, ``L`` licence, ``o`` origin (the
    source package path, as opkg's ``Source:``), ``p`` provides, ``F`` a directory and
    ``R`` a file in the last ``F``. apk keeps no CPE.
    """
    packages: list[dict[str, Any]] = []
    for block in raw.split(b"\n\n"):
        fields: dict[str, str] = {}
        provides: list[str] = []
        files: list[str] = []
        truncated = False
        folder = b""
        for line in block.split(b"\n"):
            if len(line) < 2 or line[1:2] != b":":
                continue
            key, value = chr(line[0]), line[2:].rstrip(b"\r")
            if key == "F":
                folder = value.strip(b"/")
            elif key == "R":
                if len(files) >= MAX_FILES_PER_PACKAGE:
                    truncated = True
                elif value and b"/" not in value and value not in (b".", b".."):
                    path = folder + b"/" + value if folder else value
                    files.append(show(path)[:1024])
            elif key == "p":
                provides = [show(v.split(b"=", 1)[0])[:128] for v in value.split(b" ") if v][:64]
            elif key in "PVALo" and key not in fields:
                fields[key] = clip(show(value).strip())
        if not fields:
            continue
        name = fields.get("P", "")
        if not PACKAGE_NAME.match(name):
            notes.append(f"skipped an apk entry with an invalid package name: {name[:80]!r}")
            continue
        origin = fields.get("o") or None
        packages.append(
            {
                "manager": "apk",
                "name": name,
                "version": fields.get("V", ""),
                "architecture": fields.get("A") or None,
                "source": origin,
                "source_name": origin.rsplit("/", 1)[-1] if origin else None,
                "license": fields.get("L") or None,
                "cpe_id": None,
                "provides": provides,
                "files": files,
                "files_truncated": truncated,
            }
        )
        if len(packages) >= MAX_PACKAGES:
            notes.append("apk database has more packages than the limit; truncated")
            break
    return packages


def apk_packages(rootfs: bytes, notes: list[str]) -> list[dict[str, Any]] | None:
    raw = read_regular(os.path.join(rootfs, b"lib/apk/db/installed"), DB_LIMIT + 1)
    if raw is None:
        return None
    if len(raw) > DB_LIMIT:
        notes.append("apk database larger than the read limit; truncated")
        raw = raw[:DB_LIMIT]
    return parse_apk_installed(raw, notes)


def dpkg_packages(rootfs: bytes, notes: list[str]) -> list[dict[str, Any]] | None:
    status = read_regular(os.path.join(rootfs, b"var/lib/dpkg/status"), DB_LIMIT + 1)
    if status is None:
        return None
    if len(status) > DB_LIMIT:
        notes.append("dpkg status database larger than the read limit; truncated")
        status = status[:DB_LIMIT]
    info = os.path.join(rootfs, b"var/lib/dpkg/info")
    packages = []
    for entry in parse_stanzas(status):
        if entry.get("Status", "").split()[-1:] != ["installed"]:
            continue
        name = entry.get("Package", "")
        if not PACKAGE_NAME.match(name):
            notes.append(f"skipped a dpkg entry with an invalid package name: {name[:80]!r}")
            continue
        arch = entry.get("Architecture") or ""
        candidates = [os.fsencode(name) + b".list"]
        if ARCH_NAME.match(arch):
            candidates.insert(0, os.fsencode(f"{name}:{arch}") + b".list")
        files: list[str] = []
        truncated = False
        for candidate in candidates:
            listing = read_regular(os.path.join(info, candidate), LIST_LIMIT)
            if listing is not None:
                files, truncated = parse_list(listing)
                break
        source = entry.get("Source")
        packages.append(
            {
                "manager": "dpkg",
                "name": name,
                "version": entry.get("Version", ""),
                "architecture": arch or None,
                "source": source.split(" ", 1)[0] if source else None,
                "source_name": None,
                "license": None,
                "cpe_id": None,
                "provides": split_list_field(entry.get("Provides")),
                "files": files,
                "files_truncated": truncated,
            }
        )
    return packages


def read_release(rootfs: bytes, candidates: tuple[bytes, ...]) -> dict[str, str] | None:
    for rel in candidates:
        raw = read_regular(os.path.join(rootfs, rel), META_LIMIT)
        if raw is not None:
            return parse_env_file(raw)
    return None


def module_dirs(rootfs: bytes) -> list[str]:
    base = os.path.join(rootfs, b"lib/modules")
    if not is_dir_nofollow(base):
        return []
    try:
        names = sorted(os.listdir(base))
    except OSError:
        return []
    found = []
    for name in names:
        text = show(name)
        if VERSION_DIR.match(text) and is_dir_nofollow(os.path.join(base, name)):
            found.append(text)
    return found[:MAX_MODULE_DIRS]


def rootfs_evidence(root: bytes, rel_parts: list[bytes]) -> dict[str, Any]:
    rootfs = os.path.join(root, *rel_parts) if rel_parts else root
    notes: list[str] = []
    packages = opkg_packages(rootfs, notes)
    manager: str | None = "opkg" if packages is not None else None
    for name, reader in (("dpkg", dpkg_packages), ("apk", apk_packages)):
        found = reader(rootfs, notes)
        if found is None:
            continue
        if packages is None:
            packages, manager = found, name
        else:
            notes.append(f"both {manager} and {name} databases present; only {manager} was used")
    apk = (
        manager == "apk"
        or read_regular(os.path.join(rootfs, b"lib/apk/db/installed"), 1) is not None
    )
    return {
        "path": show(b"/".join(rel_parts)) or ".",
        "os_release": read_release(rootfs, (b"usr/lib/os-release", b"etc/os-release")),
        "openwrt_release": read_release(rootfs, (b"etc/openwrt_release",)),
        "package_manager": manager,
        "apk_db": apk,
        "packages": packages or [],
        "module_dirs": module_dirs(rootfs),
        "notes": notes,
    }


# --- tree walk and signatures ---------------------------------------------------------


def scan(root: str) -> dict[str, Any]:
    root_b = os.fsencode(root)
    rootfs_parts: list[list[bytes]] = []
    hits: dict[tuple[str, str], dict[str, Any]] = {}
    stats = {"files": 0, "bytes": 0, "skipped_large": 0, "truncated": False}
    entries_seen = 0

    stack: list[tuple[bytes, list[bytes], list[bytes] | None]] = [(root_b, [], None)]
    while stack:
        dir_path, dir_parts, rootfs = stack.pop()
        try:
            with os.scandir(dir_path) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            continue
        if is_rootfs({e.name for e in entries}):
            rootfs = dir_parts
            rootfs_parts.append(dir_parts)
        for entry in entries:
            entries_seen += 1
            if entries_seen > MAX_ENTRIES:
                stats["truncated"] = True
                break
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            parts = [*dir_parts, entry.name]
            if stat.S_ISDIR(st.st_mode):
                stack.append((entry.path, parts, rootfs))
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            in_rootfs = rootfs is not None
            if not in_rootfs and st.st_size < OUTSIDE_MIN_BYTES:
                continue
            if st.st_size > SIG_FILE_LIMIT:
                stats["skipped_large"] += 1
                continue
            if stats["bytes"] + st.st_size > SIG_TOTAL_LIMIT:
                stats["truncated"] = True
                continue
            data = read_regular(entry.path, SIG_FILE_LIMIT)
            if data is None:
                continue
            if in_rootfs and data[:4] != b"\x7fELF":
                continue
            stats["files"] += 1
            stats["bytes"] += len(data)
            location = {
                "path": show(b"/".join(parts)),
                "rootfs": None if rootfs is None else (show(b"/".join(rootfs)) or "."),
                "rootfs_path": None if rootfs is None else show(b"/".join(parts[len(rootfs) :])),
            }
            for component, pattern in SIGNATURES:
                match = pattern.search(data)
                if match is None:
                    continue
                version = show(match.group(1))
                hit = hits.setdefault(
                    (component, version),
                    {
                        "component": component,
                        "version": version,
                        "count": 0,
                        "example": show(match.group(0))[:MAX_MATCH_TEXT],
                        "locations": [],
                    },
                )
                hit["count"] += 1
                if len(hit["locations"]) < MAX_LOCATIONS:
                    hit["locations"].append(location)
        if stats["truncated"] and entries_seen > MAX_ENTRIES:
            break

    rootfs_parts.sort()
    return {
        "rootfs": [rootfs_evidence(root_b, parts) for parts in rootfs_parts],
        "signatures": [hits[key] for key in sorted(hits)],
        "scanned": stats,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("root", help="the unblob extract directory")
    args = parser.parse_args(argv)
    json.dump({"version": 1, **scan(args.root)}, sys.stdout, separators=(",", ":"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
