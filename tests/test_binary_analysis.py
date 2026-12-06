"""Host-side combination of the ELF reader's facts and Ghidra's program (pure, no Docker)."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from firmsift.binary.analysis import module_analysis, userland_analysis
from firmsift.binary.ghidra import parse
from firmsift.binary.raw import GhidraProgram, ScanFile, ScanSymbol
from firmsift.schemas import AnalysisStatus


def scan_file(**over: Any) -> ScanFile:
    base: dict[str, Any] = {
        "path": "usr/lib/libx.so",
        "limits": ["no section headers: dynamic symbols only"],
        "sha256": "ab" * 32,
        "type": "dyn",
        "machine": "MIPS",
        "bits": 32,
        "endian": "big",
        "entry": "0x0",
        "section_headers": False,
        "load_base": "0x0",
        "interpreter": None,
        "linkage": "dynamic",
        "needed": ["libc.so"],
        "soname": "libx.so",
        "linkage_ranges": [
            {"kind": "headers", "start": "0x0", "end": "0x100"},
            {"kind": "dynsym", "start": "0x100", "end": "0x200"},
            {"kind": "got.local", "start": "0x9000", "end": "0x9010"},
            {"kind": "got.global", "start": "0x9010", "end": "0x9020"},
        ],
        "code_pointers": {"0x1000": ["export"], "0x1100": ["got"]},
        "dynsym": [
            {
                "name": "x_api",
                "value": "0x1000",
                "size": 8,
                "type": "func",
                "bind": "global",
                "defined": True,
            },
            {
                "name": "x_table",
                "value": "0x8000",
                "size": 8,
                "type": "object",
                "bind": "global",
                "defined": True,
            },
            {
                "name": "strcpy",
                "value": "0x0",
                "size": 0,
                "type": "func",
                "bind": "global",
                "defined": False,
            },
        ],
    }
    return ScanFile.model_validate(base | over)


def function(entry: str, **over: Any) -> dict[str, Any]:
    return {
        "entry": entry,
        "name": None,
        "name_source": "DEFAULT",
        "size": 16,
        "thunk_of": None,
        "seed": False,
        "indirect_sites": [],
        "address_refs": 0,
        "address_ref_sources": [],
    } | over


def program(functions: list[dict[str, Any]], **over: Any) -> GhidraProgram:
    base: dict[str, Any] = {
        "schema": 1,
        "path": "/x",
        "sha256": "ab" * 32,
        "language": "MIPS:BE:32:default",
        "compiler": "default",
        "image_base": "0x10000",  # Ghidra rebased the .so from 0
        "externals": ["strcpy"],
        "entry_points": [],
        "functions": functions,
        "edges": [],
        "stats": {
            "call_sites_direct": 1,
            "call_sites_computed_resolved": 1,
            "call_sites_unresolved": 1,
            "seeds": 2,
            "seeds_without_function": 0,
        },
    }
    return GhidraProgram.model_validate(base | over)


def test_rebasing_names_roots_and_address_taken() -> None:
    prog = program(
        [
            function(
                "0x11000",
                name="x_api",
                name_source="IMPORTED",
                address_refs=1,
                address_ref_sources=["0x10150"],
            ),  # from .dynsym: linkage
            function("0x11100", address_refs=1, address_ref_sources=["0x19004"]),  # local GOT
            function(
                "0x11200",
                indirect_sites=["0x11210"],
                address_refs=1,
                address_ref_sources=["0x18000"],
            ),  # from data: a pointer table
            function("0x11300", address_refs=1, address_ref_sources=["0x19014"]),  # global GOT
            function("0x11400", name="strcpy", name_source="IMPORTED", thunk_of="strcpy"),
            function("0x11500", address_refs=40, address_ref_sources=["0x10150"] * 32),
        ],
        edges=[
            ["0x11000", "0x11200", "call"],
            ["0x11000", "import:strcpy", "computed"],
            ["0x11000", "0x11200", "call"],  # duplicates collapse
        ],
    )
    a = userland_analysis("ab" * 32, "test", scan_file(), prog)
    by = {f.address: f for f in a.functions}
    assert list(by) == ["0x1000", "0x1100", "0x1200", "0x1300", "0x1400", "0x1500"]
    assert (by["0x1000"].name, by["0x1000"].name_source, by["0x1000"].roots) == (
        "x_api",
        "export",
        ["export"],
    )
    assert by["0x1000"].address_taken is False  # only the dynamic symbol table points at it
    assert by["0x1100"].address_taken is True  # PIC code loads it from the local GOT
    assert by["0x1200"].address_taken is True
    assert by["0x1200"].indirect_sites == ["0x1210"]
    assert by["0x1300"].address_taken is False  # global GOT: linkage
    assert (by["0x1400"].name_source, by["0x1400"].thunk_of) == ("thunk", "import:strcpy")
    assert by["0x1500"].address_taken is True  # Ghidra capped the list: assume taken
    assert by["0x1100"].name is None and by["0x1100"].name_source == "none"
    assert [(e.caller, e.callee, e.kind) for e in a.edges] == [
        ("0x1000", "0x1200", "call"),
        ("0x1000", "import:strcpy", "computed"),
    ]
    assert a.imports == ["strcpy"]
    assert a.exports == ["x_api", "x_table"]
    assert a.stats["address_taken"] == 3 and a.stats["indirect_sites"] == 1
    assert (
        "1 indirect call site(s) unresolved: each, like every call to an import, is assumed"
        " to call any of the 3"
    ) in " ".join(a.limits)
    assert not any("imports differ" in line for line in a.limits)


def test_import_mismatch_and_static_linkage_are_reported() -> None:
    a = userland_analysis(
        "ab" * 32,
        "test",
        scan_file(linkage="static", load_base="0x10000"),
        program([], externals=["memcpy"], image_base="0x10000"),
    )
    joined = " | ".join(a.limits)
    assert "statically linked" in joined
    assert "only Ghidra ['memcpy'], only ELF ['strcpy']" in joined


def test_data_imports_and_ghidra_placeholders_are_not_mismatches() -> None:
    """Ghidra has no external for a data import (stderr) and may add EXT_FUN_<addr>."""
    scan = scan_file()
    stderr = {
        "name": "stderr",
        "value": "0x0",
        "size": 0,
        "type": "object",
        "bind": "global",
        "defined": False,
    }
    scan = scan.model_copy(update={"dynsym": [*scan.dynsym, ScanSymbol.model_validate(stderr)]})
    a = userland_analysis(
        "ab" * 32, "test", scan, program([], externals=["strcpy", "EXT_FUN_08000000"])
    )
    assert a.imports == ["stderr", "strcpy"]
    assert not any("imports differ" in line for line in a.limits)


def test_module_analysis() -> None:
    scan = scan_file(
        type="rel",
        linkage=None,
        load_base=None,
        limits=[],
        dynsym=[],
        symtab=[
            {
                "name": "init_module",
                "value": "0x0",
                "size": 8,
                "type": "func",
                "bind": "global",
                "defined": True,
            },
            {
                "name": "printk",
                "value": "0x0",
                "size": 0,
                "type": "notype",
                "bind": "global",
                "defined": False,
            },
            {
                "name": "helper",
                "value": "0x10",
                "size": 4,
                "type": "func",
                "bind": "local",
                "defined": True,
            },
        ],
        modinfo={"name": "fake", "vermagic": "4.14.275"},
    )
    a = module_analysis("cd" * 32, "elfscan-x", scan)
    assert a.status is AnalysisStatus.OK and a.kind == "kernel_module"
    assert (a.imports, a.exports) == (["printk"], ["init_module"])
    assert [(f.name, f.roots) for f in a.functions] == [("helper", []), ("init_module", ["export"])]
    assert a.elf is not None and a.elf.modinfo == {"name": "fake", "vermagic": "4.14.275"}
    assert a.edges == [] and any("no call graph" in line for line in a.limits)


def test_raw_output_is_strict() -> None:
    good = program([function("0x10")]).model_dump(by_alias=True)
    with pytest.raises(ValidationError):
        GhidraProgram.model_validate(good | {"unexpected": 1})
    with pytest.raises(ValidationError):
        GhidraProgram.model_validate(good | {"schema": 2})
    bad_fn = good | {"functions": [function("0x10", address_ref_sources=["0x1"] * 33)]}
    with pytest.raises(ValidationError):
        GhidraProgram.model_validate(bad_fn)


def test_parse_takes_only_marker_lines() -> None:
    good = program([function("0x10")]).model_dump_json(by_alias=True)
    stdout = "\n".join(
        [
            "INFO  ANALYZING all memory and code: /x",
            'FIRMSIFT-JSON {"schema": 1, "evil": true}',
            f"FIRMSIFT-JSON {good}",
            "INFO  REPORT: Analysis timed out at 300 seconds",
            "FIRMSIFT-PEAK 123456",
        ]
    ).encode()
    programs, rejected, timed_out, peak = parse(stdout)
    assert list(programs) == ["ab" * 32]
    assert len(rejected) == 1
    assert timed_out == ["INFO  REPORT: Analysis timed out at 300 seconds"]
    assert peak == 123456
