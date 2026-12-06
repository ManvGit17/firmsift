"""FirmSift's ELF reader (firmsift/binary/elfscan.py) on the committed MIPS fixtures, a
hand-built kernel module, and broken input. Pure Python: no Docker needed."""

from __future__ import annotations

import json
import random
import struct
from pathlib import Path
from typing import Any

import pytest

from firmsift.binary import elfscan
from firmsift.binary.raw import ScanOutput

FIXTURES = Path(__file__).parent / "fixtures" / "binaries"
EXPECTED = json.loads((FIXTURES / "expected.json").read_text())


def scan(name: str) -> dict[str, Any]:
    return elfscan.describe(str(FIXTURES), name)


@pytest.mark.parametrize("name", EXPECTED["callgraph"]["variants"])
def test_executable_facts(name: str) -> None:
    truth = EXPECTED["callgraph"]
    f = scan(name)
    assert "error" not in f
    assert (f["type"], f["machine"], f["bits"], f["endian"]) == ("exec", "MIPS", 32, "big")
    assert f["interpreter"] == truth["interpreter"]
    assert f["needed"] == truth["needed"]
    assert f["rpath"] == truth["rpath"]
    assert f["linkage"] == "dynamic"
    assert sorted(s["name"] for s in f["dynsym"] if not s["defined"]) == truth["imports"]
    # main is reached only through the GOT (handed to __libc_start_main): a code pointer.
    assert f["code_pointers"][truth["functions"]["main"]] == ["got"]
    assert f["code_pointers"][f["entry"]] == ["entry"]
    # d and e are reached only through a function-pointer table in .data: data pointers.
    funcs = truth["functions"]
    assert {a for a, why in f["code_pointers"].items() if why == ["data"]} == {
        funcs["d"],
        funcs["e"],
    }
    kinds = {r["kind"] for r in f["linkage_ranges"]}
    assert {"headers", "dynsym", "got.local", "got.global"} <= kinds
    stripped = name.endswith("sstripped")
    assert f["section_headers"] is not stripped
    assert ("no section headers: dynamic symbols only" in f["limits"]) is stripped


@pytest.mark.parametrize("name", EXPECTED["libcg"]["variants"])
def test_library_facts(name: str) -> None:
    truth = EXPECTED["libcg"]
    f = scan(name)
    assert (f["type"], f["soname"], f["needed"], f["interpreter"]) == (
        "dyn",
        truth["soname"],
        truth["needed"],
        None,
    )
    assert f["load_base"] == "0x0"
    defined = {s["name"]: s["value"] for s in f["dynsym"] if s["defined"] and s["type"] == "func"}
    assert sorted(defined) == truth["exports"]
    assert {defined[n] for n in truth["exports"]} == {
        truth["functions"][n] for n in truth["exports"]
    }
    assert all(f["code_pointers"][defined[n]] == ["export"] for n in truth["exports"])


def test_output_validates() -> None:
    names = [*EXPECTED["callgraph"]["variants"], *EXPECTED["libcg"]["variants"]]
    out = ScanOutput.model_validate(
        {"version": 1, "files": [elfscan.describe(str(FIXTURES), n) for n in names]}
    )
    assert [f.path for f in out.files] == names


def test_main_prints_json(capsys: pytest.CaptureFixture[str]) -> None:
    assert elfscan.main([str(FIXTURES), "libcg.so", "missing"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["version"] == 1
    assert out["files"][1] == {
        "path": "missing",
        "limits": [],
        "error": "not a readable regular file",
    }


def _module() -> bytes:
    """A minimal big-endian ELF32 relocatable file shaped like a kernel module."""
    strtab = b"\0init_module\0printk\0helper\0"
    syms = [
        (0, 0, 0, 0, 0, 0),
        (1, 0, 8, (1 << 4) | 2, 0, 1),  # global function init_module
        (13, 0, 0, (1 << 4) | 0, 0, 0),  # undefined printk
        (20, 0x10, 4, (0 << 4) | 2, 0, 1),  # local function helper
    ]
    symtab = b"".join(struct.pack(">IIIBBH", *s) for s in syms)
    modinfo = b"license=GPL\0depends=\0name=fake\0vermagic=4.14.275 mod_unload MIPS32_R2 32BIT \0"
    shstrtab = b"\0.symtab\0.strtab\0.modinfo\0.shstrtab\0"
    body = bytearray(52)
    offsets = []
    for blob in (symtab, strtab, modinfo, shstrtab):
        offsets.append(len(body))
        body += blob
    shoff = len(body)
    sections = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (1, 2, 0, 0, offsets[0], len(symtab), 2, 1, 4, 16),
        (9, 3, 0, 0, offsets[1], len(strtab), 0, 0, 1, 0),
        (17, 1, 0, 0, offsets[2], len(modinfo), 0, 0, 1, 0),
        (26, 3, 0, 0, offsets[3], len(shstrtab), 0, 0, 1, 0),
    ]
    for s in sections:
        body += struct.pack(">IIIIIIIIII", *s)
    body[:52] = (
        b"\x7fELF\x01\x02\x01"
        + bytes(9)
        + struct.pack(">HHIIIIIHHHHHH", 1, 8, 1, 0, 0, shoff, 0, 52, 0, 0, 40, len(sections), 4)
    )
    return bytes(body)


def test_kernel_module(tmp_path: Path) -> None:
    (tmp_path / "fake.ko").write_bytes(_module())
    f = elfscan.describe(str(tmp_path), "fake.ko")
    assert f["type"] == "rel" and f["limits"] == []
    assert [(s["name"], s["defined"], s["bind"], s["type"]) for s in f["symtab"]] == [
        ("init_module", True, "global", "func"),
        ("printk", False, "global", "notype"),
        ("helper", True, "local", "func"),
    ]
    assert f["modinfo"] == {
        "license": "GPL",
        "depends": "",
        "name": "fake",
        "vermagic": "4.14.275 mod_unload MIPS32_R2 32BIT ",
    }


def test_refuses_unsafe_paths(tmp_path: Path) -> None:
    (tmp_path / "real").write_bytes((FIXTURES / "libcg.so").read_bytes())
    (tmp_path / "link").symlink_to(tmp_path / "real")
    for rel in ("link", "../real", "/etc/passwd", "a//b", "."):
        assert elfscan.describe(str(tmp_path), rel)["error"] == "not a readable regular file"


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\x7fELF",
        b"\x7fELF\x03\x01" + bytes(60),  # bad class
        b"\x7fELF\x01\x02\x01" + bytes(9) + struct.pack(">HH", 2, 8),  # truncated header
        b"MZ" + bytes(100),
    ],
)
def test_broken_headers_give_errors(tmp_path: Path, data: bytes) -> None:
    (tmp_path / "x").write_bytes(data)
    f = elfscan.describe(str(tmp_path), "x")
    assert "error" in f


def test_mutated_files_never_crash(tmp_path: Path) -> None:
    """Hostile bytes: 400 randomly corrupted copies of the fixtures are each either parsed or
    reported as an error; none raises."""
    rng = random.Random(4)  # noqa: S311 - test data, not cryptography; fixed seed
    originals = [(FIXTURES / n).read_bytes() for n in ("callgraph.sstripped", "libcg.so")]
    originals.append(_module())
    target = tmp_path / "m"
    errors = 0
    for i in range(400):
        data = bytearray(originals[i % len(originals)])
        for _ in range(rng.randint(1, 8)):
            pos = rng.randrange(min(len(data), 512) if rng.random() < 0.7 else len(data))
            data[pos] = rng.randrange(256)
        target.write_bytes(bytes(data))
        f = elfscan.describe(str(tmp_path), "m")
        errors += "error" in f
        json.dumps(f)  # always serialisable
    assert errors < 400  # most mutations still parse; the point is that none raised


def test_trailing_zeros_cut_by_sstrip(tmp_path: Path) -> None:
    """OpenWrt's sstrip also drops trailing zero bytes, so a segment's last words (here the
    local GOT's) can lie past the end of the file. That is not an error."""
    data = (FIXTURES / "callgraph.sstripped").read_bytes()
    elf = elfscan.Elf(data)
    got = next(r for r in scan("callgraph.sstripped")["linkage_ranges"] if r["kind"] == "got.local")
    cut = elf.vaddr_to_offset(int(got["start"], 16))
    assert cut is not None
    (tmp_path / "cut").write_bytes(data[: cut + 12])  # keep three GOT words
    f = elfscan.describe(str(tmp_path), "cut")
    assert "error" not in f, f.get("error")
    assert f["needed"] == EXPECTED["callgraph"]["needed"]
    assert f["code_pointers"][f["entry"]] == ["entry"]


def test_mips16_start_code_constant(tmp_path: Path) -> None:
    """In a MIPS16e file (EF_MIPS_ARCH_ASE_M16), musl's start code builds main's odd address
    with lui/addiu; the reader reports it as a ``const`` code pointer, bit 0 kept."""
    data = bytearray((FIXTURES / "callgraph.sstripped").read_bytes())
    (flags,) = struct.unpack_from(">I", data, 36)
    struct.pack_into(">I", data, 36, flags | 0x0400_0000)
    elf = elfscan.Elf(bytes(data))
    at = elf.vaddr_to_offset(elf.entry)
    assert at is not None
    main = int(EXPECTED["callgraph"]["functions"]["main"], 16) | 1
    hi, lo = (main + 0x8000) >> 16, main & 0xFFFF
    struct.pack_into(
        ">II", data, at, (0x0F << 26) | (4 << 16) | hi, (0x09 << 26) | (4 << 21) | (4 << 16) | lo
    )
    (tmp_path / "m16").write_bytes(bytes(data))
    f = elfscan.describe(str(tmp_path), "m16")
    assert "error" not in f
    assert f["code_pointers"][f"{main:#x}"] == ["const"]
    # Without the flag, odd constants are not code pointers.
    struct.pack_into(">I", data, 36, flags)
    (tmp_path / "m32").write_bytes(bytes(data))
    assert f"{main:#x}" not in elfscan.describe(str(tmp_path), "m32")["code_pointers"]
