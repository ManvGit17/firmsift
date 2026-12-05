"""The walker, run on the host against a synthetic tree (no firmware involved).

ELF files are hand-built headers, so the expected machine/endianness/interpreter/stripped
values are known exactly.
"""

from __future__ import annotations

import json
import os
import struct
from pathlib import Path
from typing import Any

import pytest

from firmsift.schemas import WalkOutput
from firmsift.unpack import walk

ET_REL, ET_EXEC, ET_DYN = 1, 2, 3
EM_MIPS, EM_ARM, EM_X86_64 = 8, 40, 62


def make_elf(
    *,
    bits: int = 32,
    endian: str = "<",
    e_type: int = ET_EXEC,
    machine: int = EM_MIPS,
    interp: bytes | None = None,
    symtab: bool = False,
) -> bytes:
    ehsize, phentsize, shentsize = (52, 32, 40) if bits == 32 else (64, 56, 64)
    ph = tail = b""
    phnum = 0
    if interp is not None:
        data = interp + b"\0"
        off = ehsize + phentsize
        if bits == 32:
            ph = struct.pack(endian + "8I", 3, off, 0, 0, len(data), len(data), 4, 1)
        else:
            ph = struct.pack(endian + "IIQQQQQQ", 3, 4, off, 0, 0, len(data), len(data), 1)
        phnum, tail = 1, data
    shoff = ehsize + len(ph) + len(tail)
    sh = b""
    shnum = 0
    if symtab:
        sh = bytes(shentsize) + struct.pack(endian + "II", 0, 2) + bytes(shentsize - 8)
        shnum = 2
    ident = b"\x7fELF" + bytes([1 if bits == 32 else 2, 1 if endian == "<" else 2, 1]) + bytes(9)
    fields = (
        e_type,
        machine,
        1,
        0,
        ehsize if phnum else 0,
        shoff if shnum else 0,
        0,
        ehsize,
        phentsize,
        phnum,
        shentsize,
        shnum,
        0,
    )
    fmt = "HHIIIIIHHHHHH" if bits == 32 else "HHIQQQIHHHHHH"
    return ident + struct.pack(endian + fmt, *fields) + ph + tail + sh


def put(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(mode)


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    root = tmp_path / "extract"
    put(root / "image_extract" / "0-512.unknown", os.urandom(512))
    fs = root / "image_extract" / "rootfs"
    musl = b"/lib/ld-musl-mips-sf.so.1"
    put(fs / "bin" / "busybox", make_elf(endian=">", e_type=ET_EXEC), 0o4755)
    (fs / "bin" / "sh").symlink_to("busybox")
    put(fs / "lib" / "libc.so", make_elf(machine=EM_ARM, e_type=ET_DYN))
    put(
        fs / "usr" / "sbin" / "dropbear",
        make_elf(bits=64, e_type=ET_DYN, machine=EM_X86_64, interp=musl, symtab=True),
    )
    put(fs / "lib" / "modules" / "4.14" / "nf.ko", make_elf(e_type=ET_REL))
    put(fs / "etc" / "init.d" / "boot", b"#!/bin/sh /etc/rc.common\nboot() { :; }\n", 0o755)
    put(fs / "etc" / "config" / "network", b"config interface 'lan'\n")
    put(fs / "etc" / "dropbear" / "dropbear_rsa_host_key", b"\x00\x00\x00\x07ssh-rsa")
    put(fs / "etc" / "ssl" / "server.crt", b"-----BEGIN CERTIFICATE-----\nMIIB\n")
    put(fs / "etc" / "shadow-ish", b"root::0:0:99999:7:::\n", 0o666)
    put(fs / "usr" / "lib" / "lua" / "x.lua", b"return 1\n")
    put(fs / "www" / "index.html", b"<html></html>")
    put(fs / "usr" / "bin" / "truncated", b"\x7fELF\x01")
    (fs / "tmp").mkdir()
    (fs / "tmp" / "loop").symlink_to("loop")
    (fs / "tmp" / "escape").symlink_to("/etc/passwd")
    os.mkfifo(fs / "tmp" / "fifo")
    put(root / "image_extract" / os.fsdecode(b"bad\xffname"), b"x")
    return root


def by_path(result: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {f["path"]: f for f in result["files"]}


def test_finds_rootfs_and_classifies(tree: Path) -> None:
    result = walk.walk(str(tree))
    files = by_path(result)
    fs = "image_extract/rootfs"
    assert result["rootfs"] == [fs]
    kinds = {p.removeprefix(fs + "/"): f["kind"] for p, f in files.items() if f["rootfs"] == fs}
    assert kinds == {
        "bin/busybox": "binary",
        "bin/sh": "symlink",
        "lib/libc.so": "library",
        "usr/sbin/dropbear": "binary",
        "lib/modules/4.14/nf.ko": "kernel_module",
        "etc/init.d/boot": "script",
        "etc/config/network": "config",
        "etc/dropbear/dropbear_rsa_host_key": "cert_key",
        "etc/ssl/server.crt": "cert_key",
        "etc/shadow-ish": "config",
        "usr/lib/lua/x.lua": "script",
        "www/index.html": "other",
        "usr/bin/truncated": "other",
        "tmp/loop": "symlink",
        "tmp/escape": "symlink",
    }
    assert files["image_extract/0-512.unknown"]["rootfs"] is None
    assert files[f"{fs}/etc/config/network"]["rootfs_path"] == "etc/config/network"
    assert result["skipped_special"] == 1  # the FIFO: counted, never opened


def test_elf_details(tree: Path) -> None:
    files = by_path(walk.walk(str(tree)))
    fs = "image_extract/rootfs/"
    busybox = files[fs + "bin/busybox"]["detail"]
    assert busybox["machine"] == "MIPS"
    assert busybox["endian"] == "big"
    assert busybox["bits"] == 32
    assert busybox["interpreter"] is None
    assert busybox["stripped"] is True
    assert busybox["section_headers"] is False
    dropbear = files[fs + "usr/sbin/dropbear"]["detail"]
    assert dropbear["machine"] == "x86-64"
    assert dropbear["interpreter"] == "/lib/ld-musl-mips-sf.so.1"
    assert dropbear["stripped"] is False
    assert files[fs + "lib/libc.so"]["detail"]["machine"] == "ARM"
    assert files[fs + "usr/bin/truncated"]["detail"] == {"error": "truncated header"}


def test_symlinks_are_recorded_not_followed(tree: Path) -> None:
    files = by_path(walk.walk(str(tree)))
    fs = "image_extract/rootfs/"
    assert files[fs + "bin/sh"]["link_target"] == "busybox"
    assert files[fs + "tmp/loop"]["link_target"] == "loop"
    escape = files[fs + "tmp/escape"]
    assert escape["link_target"] == "/etc/passwd"
    assert escape["sha256"] is None  # the host's /etc/passwd was not read


def test_flags_hashes_and_details(tree: Path) -> None:
    files = by_path(walk.walk(str(tree)))
    fs = "image_extract/rootfs/"
    assert files[fs + "bin/busybox"]["flags"] == ["setuid"]
    assert files[fs + "etc/shadow-ish"]["flags"] == ["world_writable"]
    assert files[fs + "etc/init.d/boot"]["detail"] == {"shebang": "/bin/sh /etc/rc.common"}
    assert files[fs + "etc/ssl/server.crt"]["detail"] == {"pem": ["CERTIFICATE"]}
    assert len(files[fs + "www/index.html"]["sha256"]) == 64


def test_undecodable_names_are_escaped(tree: Path) -> None:
    files = by_path(walk.walk(str(tree)))
    assert "image_extract/bad\\xffname" in files


def test_main_output_validates(tree: Path, capsys: pytest.CaptureFixture[str]) -> None:
    report = tree.parent / "report.json"
    report.write_text(json.dumps(REPORT), encoding="utf-8")
    peak = tree.parent / "memory.peak"
    peak.write_text("613416960\n", encoding="ascii")
    assert walk.main([str(tree), "--unblob-report", str(report), "--memory-peak", str(peak)]) == 0
    out = WalkOutput.model_validate_json(capsys.readouterr().out)
    assert out.rootfs == ["image_extract/rootfs"]
    assert out.memory_peak_bytes == 613416960
    assert out.counts["binary"] == 2
    assert out.unblob is not None
    assert out.unblob["chunks"] == {"lzma": 1, "padding": 1}
    assert out.unblob["unknown_chunks"] == 1
    assert out.unblob["unknown_bytes"] == 512
    assert out.unblob["problem_counts"] == {"WARNING": 1}
    assert out.unblob["problems"][0]["command"].startswith("7z x")


def test_missing_or_bad_report(tmp_path: Path) -> None:
    assert walk.summarise_report(str(tmp_path / "absent.json")) is None
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert walk.summarise_report(str(bad)) == {"error": "report is not valid JSON"}


def test_empty_tree(tmp_path: Path) -> None:
    (tmp_path / "extract").mkdir()
    result = walk.walk(str(tmp_path / "extract"))
    assert result["rootfs"] == []
    assert result["files"] == []


# Shaped like unblob 26.11.26's --report output (see the Phase 1 probe in ADR 0004).
REPORT = [
    {
        "task": {"path": "/data/input/image", "depth": 0},
        "reports": [
            {"path": "/data/input/image", "size": 1048576, "__typename__": "StatReport"},
            {
                "id": "10:2",
                "start_offset": 0,
                "end_offset": 512,
                "size": 512,
                "__typename__": "UnknownChunkReport",
            },
            {
                "id": "10:1",
                "handler_name": "lzma",
                "extraction_reports": [
                    {
                        "severity": "WARNING",
                        "command": "7z x -y /data/output/extract/image_extract/512.lzma -so",
                        "exit_code": 2,
                        "__typename__": "ExtractCommandFailedReport",
                    }
                ],
                "__typename__": "ChunkReport",
            },
            {"id": "10:3", "handler_name": "padding", "__typename__": "ChunkReport"},
        ],
    }
]
