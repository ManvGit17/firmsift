"""Inventory an extracted firmware tree: binaries, libraries, scripts, configs, certs/keys.

This file runs **inside the sandbox container** (``python3 -I``, read-only volume, no
network), so it uses the standard library only and must work on Python 3.12-3.14.

Rules, because the tree is attacker-controlled:
- ``lstat`` only; symlinks are recorded, never followed (files are opened with O_NOFOLLOW).
- Device nodes, FIFOs and sockets are counted and skipped, never opened.
- Only a bounded header is read for classification; hashing is capped by size.
- Nothing found here is executed or imported. Names are decoded for display only.

Output: one JSON document on stdout (see ``firmsift.schemas.WalkOutput``).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import struct
import sys
from typing import Any

HEADER_BYTES = 4096
HASH_LIMIT = 64 << 20
MAX_ENTRIES = 200_000
MAX_PHNUM = 512
MAX_SHNUM = 8192
REPORT_LIMIT = 256 << 20
MAX_PROBLEMS = 50

ET_REL, ET_EXEC, ET_DYN = 1, 2, 3
PT_INTERP = 3
SHT_SYMTAB = 2

ELF_MACHINES = {
    2: "SPARC",
    3: "x86",
    8: "MIPS",
    10: "MIPS_RS3_LE",
    20: "PowerPC",
    21: "PowerPC64",
    40: "ARM",
    42: "SuperH",
    50: "IA-64",
    62: "x86-64",
    93: "ARCompact",
    183: "AArch64",
    195: "ARCv2",
    243: "RISC-V",
    258: "LoongArch",
}

SCRIPT_EXT = {".sh", ".lua", ".pl", ".py", ".rb", ".tcl", ".awk", ".php", ".cgi"}
CONFIG_EXT = {".conf", ".cfg", ".ini", ".json", ".xml", ".yaml", ".yml", ".toml", ".rules"}
KEY_EXT = {".pem", ".crt", ".cer", ".der", ".key", ".pub", ".p12", ".pfx", ".csr", ".jks"}
KEY_NAMES = {"authorized_keys", "known_hosts", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}
ROOTFS_MARKERS = (b"etc", (b"bin", b"sbin"), (b"lib", b"usr"))


def show(raw: bytes) -> str:
    """Display form of a firmware-supplied name. Not reversible; never used to open files."""
    return raw.decode("utf-8", "backslashreplace")


def is_rootfs(children: set[bytes]) -> bool:
    etc, bins, libs = ROOTFS_MARKERS
    return etc in children and any(b in children for b in bins) and any(x in children for x in libs)


def read_head(path: bytes) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        return os.read(fd, HEADER_BYTES)
    finally:
        os.close(fd)


def hash_file(path: bytes) -> str:
    digest = hashlib.sha256()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        while chunk := os.read(fd, 1 << 20):
            digest.update(chunk)
    finally:
        os.close(fd)
    return digest.hexdigest()


def parse_elf(path: bytes, head: bytes, size: int) -> dict[str, Any]:
    """Read ELF header facts with bounds checks. Errors become ``{"error": ...}``."""
    if len(head) < 52:
        return {"error": "truncated header"}
    ei_class, ei_data = head[4], head[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return {"error": "bad ident"}
    bits = 32 if ei_class == 1 else 64
    end = "<" if ei_data == 1 else ">"
    info: dict[str, Any] = {"bits": bits, "endian": "little" if ei_data == 1 else "big"}
    try:
        e_type, e_machine = struct.unpack_from(end + "HH", head, 16)
        if bits == 32:
            phoff, shoff = struct.unpack_from(end + "II", head, 28)
            phentsize, phnum, shentsize, shnum = struct.unpack_from(end + "HHHH", head, 42)
        else:
            phoff, shoff = struct.unpack_from(end + "QQ", head, 32)
            phentsize, phnum, shentsize, shnum = struct.unpack_from(end + "HHHH", head, 54)
    except struct.error:
        return {"error": "truncated header"}
    info["type"] = e_type
    info["machine"] = ELF_MACHINES.get(e_machine, f"EM_{e_machine}")
    info["interpreter"] = None
    info["section_headers"] = shnum > 0
    info["stripped"] = True

    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        ph_ok = 0 < phnum <= MAX_PHNUM and phentsize >= (32 if bits == 32 else 56)
        if ph_ok and phoff + phnum * phentsize <= size:
            table = os.pread(fd, phnum * phentsize, phoff)
            for i in range(phnum):
                base = i * phentsize
                if bits == 32:
                    p_type, p_offset, _, _, p_filesz = struct.unpack_from(
                        end + "IIIII", table, base
                    )
                else:
                    p_type, _, p_offset, _, _, p_filesz = struct.unpack_from(
                        end + "IIQQQQ", table, base
                    )
                if p_type == PT_INTERP and 0 < p_filesz <= 256 and p_offset + p_filesz <= size:
                    raw = os.pread(fd, p_filesz, p_offset).split(b"\0", 1)[0]
                    info["interpreter"] = show(raw)
        sh_ok = 0 < shnum <= MAX_SHNUM and shentsize >= (40 if bits == 32 else 64)
        if sh_ok and shoff + shnum * shentsize <= size:
            table = os.pread(fd, shnum * shentsize, shoff)
            for i in range(shnum):
                (sh_type,) = struct.unpack_from(end + "I", table, i * shentsize + 4)
                if sh_type == SHT_SYMTAB:
                    info["stripped"] = False
                    break
    except (OSError, struct.error):
        info["error"] = "truncated tables"
    finally:
        os.close(fd)
    return info


def ext_of(name: bytes) -> str:
    base = show(name).lower()
    dot = base.rfind(".")
    return base[dot:] if dot > 0 else ""


def is_shared_object_name(name: bytes) -> bool:
    return name.endswith(b".so") or b".so." in name


def classify(
    name: bytes, rel_parts: list[bytes], head: bytes, elf: dict[str, Any] | None
) -> tuple[str, dict[str, Any] | None]:
    """Return ``(kind, detail)`` for a regular file."""
    if elf is not None:
        e_type = elf.get("type")
        if e_type == ET_EXEC:
            return "binary", elf
        if e_type == ET_DYN:
            if is_shared_object_name(name) or not elf.get("interpreter"):
                return "library", elf
            return "binary", elf
        if e_type == ET_REL and name.endswith(b".ko"):
            return "kernel_module", elf
        return "other", elf
    ext = ext_of(name)
    if head.startswith(b"#!"):
        line = head[2:].split(b"\n", 1)[0].split(b"\0", 1)[0].strip()
        return "script", {"shebang": show(line[:128])}
    if b"-----BEGIN " in head:
        labels = sorted(
            {
                show(chunk.split(b"-----", 1)[0][:40])
                for chunk in head.split(b"-----BEGIN ")[1:]
                if b"-----" in chunk
            }
        )
        return "cert_key", {"pem": labels}
    if ext in KEY_EXT or show(name) in KEY_NAMES or name.endswith(b"_host_key"):
        return "cert_key", None
    if ext in SCRIPT_EXT:
        return "script", None
    if b"etc" in rel_parts[:-1] or ext in CONFIG_EXT:
        return "config", None
    return "other", None


def file_flags(mode: int) -> list[str]:
    flags = []
    if mode & stat.S_ISUID:
        flags.append("setuid")
    if mode & stat.S_ISGID:
        flags.append("setgid")
    if mode & stat.S_IWOTH:
        flags.append("world_writable")
    return flags


def walk(root: str) -> dict[str, Any]:
    root_b = os.fsencode(root)
    files: list[dict[str, Any]] = []
    rootfs_found: list[str] = []
    counts: dict[str, int] = {}
    dirs = 0
    special = 0
    truncated = False

    # Stack of (directory bytes path, path parts relative to root, enclosing rootfs parts).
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
            rootfs_found.append(show(b"/".join(dir_parts)) or ".")
        for entry in entries:
            if len(files) >= MAX_ENTRIES:
                truncated = True
                break
            parts = [*dir_parts, entry.name]
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            mode = st.st_mode
            if stat.S_ISDIR(mode):
                dirs += 1
                stack.append((entry.path, parts, rootfs))
                continue
            in_rootfs = parts[len(rootfs) :] if rootfs is not None else None
            record: dict[str, Any] = {
                "path": show(b"/".join(parts)),
                "rootfs": None if rootfs is None else (show(b"/".join(rootfs)) or "."),
                "rootfs_path": None if in_rootfs is None else show(b"/".join(in_rootfs)),
                "size": st.st_size,
                "mode": stat.S_IMODE(mode),
                "sha256": None,
                "link_target": None,
                "flags": file_flags(mode),
                "detail": None,
            }
            if stat.S_ISLNK(mode):
                record["kind"] = "symlink"
                record["flags"] = []
                try:
                    record["link_target"] = show(os.readlink(entry.path))
                except OSError:
                    record["link_target"] = None
            elif stat.S_ISREG(mode):
                try:
                    head = read_head(entry.path)
                    elf = (
                        parse_elf(entry.path, head, st.st_size) if head[:4] == b"\x7fELF" else None
                    )
                    if st.st_size <= HASH_LIMIT:
                        record["sha256"] = hash_file(entry.path)
                except OSError as exc:
                    head, elf = b"", None
                    record["detail"] = {"error": f"unreadable: {exc.strerror}"}
                kind, detail = classify(entry.name, in_rootfs or parts, head, elf)
                record["kind"] = kind
                record["detail"] = detail if record["detail"] is None else record["detail"]
            else:
                special += 1
                continue
            counts[record["kind"]] = counts.get(record["kind"], 0) + 1
            files.append(record)
        if truncated:
            break

    files.sort(key=lambda r: r["path"])
    return {
        "rootfs": sorted(rootfs_found),
        "files": files,
        "counts": dict(sorted(counts.items())),
        "dirs": dirs,
        "skipped_special": special,
        "truncated": truncated,
    }


def _problems(node: Any, out: list[dict[str, Any]], totals: dict[str, int], depth: int = 0) -> None:
    """Collect every report object that carries a severity (unblob warnings/errors)."""
    if depth > 32:
        return
    if isinstance(node, dict):
        severity = node.get("severity")
        if isinstance(severity, str):
            totals[severity] = totals.get(severity, 0) + 1
            if len(out) < MAX_PROBLEMS:
                item = {"severity": severity, "type": node.get("__typename__")}
                for key in ("handler_name", "command", "exit_code", "exception"):
                    if isinstance(node.get(key), str | int):
                        item[key] = str(node[key])[:300]
                out.append(item)
        for value in node.values():
            _problems(value, out, totals, depth + 1)
    elif isinstance(node, list):
        for value in node:
            _problems(value, out, totals, depth + 1)


def summarise_report(path: str) -> dict[str, Any] | None:
    """Condense unblob's JSON report: chunk handlers, unknown chunks, warnings/errors."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        raw = os.read(fd, REPORT_LIMIT + 1)
    finally:
        os.close(fd)
    if len(raw) > REPORT_LIMIT:
        return {"error": "report too large"}
    try:
        tasks = json.loads(raw)
    except ValueError:
        return {"error": "report is not valid JSON"}
    if not isinstance(tasks, list):
        return {"error": "unexpected report shape"}

    handlers: dict[str, int] = {}
    unknown_chunks = 0
    unknown_bytes = 0
    for task in tasks:
        reports = task.get("reports", []) if isinstance(task, dict) else []
        for rep in reports if isinstance(reports, list) else []:
            if not isinstance(rep, dict):
                continue
            kind = rep.get("__typename__")
            if kind == "ChunkReport" and isinstance(rep.get("handler_name"), str):
                handlers[rep["handler_name"]] = handlers.get(rep["handler_name"], 0) + 1
            elif kind == "UnknownChunkReport":
                unknown_chunks += 1
                if isinstance(rep.get("size"), int):
                    unknown_bytes += rep["size"]
    problems: list[dict[str, Any]] = []
    totals: dict[str, int] = {}
    _problems(tasks, problems, totals)
    return {
        "tasks": len(tasks),
        "chunks": dict(sorted(handlers.items())),
        "unknown_chunks": unknown_chunks,
        "unknown_bytes": unknown_bytes,
        "problem_counts": dict(sorted(totals.items())),
        "problems": problems,
    }


def read_memory_peak(path: str) -> int | None:
    try:
        with open(path, encoding="ascii") as fh:
            return int(fh.read(64).strip())
    except (OSError, ValueError):
        return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("root", help="the unblob extract directory")
    parser.add_argument("--unblob-report", help="unblob --report JSON to summarise")
    parser.add_argument("--memory-peak", help="file holding the unpack cgroup's memory.peak")
    args = parser.parse_args(argv)

    result: dict[str, Any] = {"version": 1, **walk(args.root)}
    result["unblob"] = summarise_report(args.unblob_report) if args.unblob_report else None
    result["memory_peak_bytes"] = read_memory_peak(args.memory_peak) if args.memory_peak else None
    json.dump(result, sys.stdout, separators=(",", ":"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
