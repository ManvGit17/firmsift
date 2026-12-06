"""What the two sandboxed readers print, validated before the host uses any of it.

``elfscan.py`` (FirmSift's ELF reader) prints one JSON document; ``FirmSiftExport.java``
(Ghidra) prints one ``FIRMSIFT-JSON`` line per program. Both read hostile bytes, so their
output is untrusted too: unknown keys are rejected and sizes are capped.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

MAX_ITEMS = 500_000  # functions, edges or symbols in one file; busybox has ~1,500 functions


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --- elfscan.py ---------------------------------------------------------------------------


class ScanSymbol(_Strict):
    name: str
    value: str
    size: int = Field(ge=0)
    type: str
    bind: str
    defined: bool
    mips16: bool = False


class ScanRange(_Strict):
    kind: Literal["headers", "dynsym", "got.local", "got.global", "got.plt"]
    start: str
    end: str


class ScanFile(_Strict):
    path: str
    limits: list[str]
    error: str | None = None
    sha256: str | None = None
    type: str | None = None
    machine: str | None = None
    bits: int | None = None
    endian: Literal["little", "big"] | None = None
    entry: str | None = None
    section_headers: bool | None = None
    mips16: bool | None = None
    load_base: str | None = None
    interpreter: str | None = None
    linkage: Literal["dynamic", "static"] | None = None
    needed: list[str] = Field(default_factory=list, max_length=256)
    soname: str | None = None
    rpath: str | None = None
    init: list[str] = Field(default_factory=list, max_length=8192)
    linkage_ranges: list[ScanRange] = Field(default_factory=list, max_length=16)
    code_pointers: dict[str, list[Literal["entry", "init", "export", "got", "data", "const"]]] = (
        Field(default_factory=dict, max_length=MAX_ITEMS)
    )
    dynsym: list[ScanSymbol] = Field(default_factory=list, max_length=MAX_ITEMS)
    symtab: list[ScanSymbol] = Field(default_factory=list, max_length=MAX_ITEMS)
    modinfo: dict[str, str] | None = None


class ScanOutput(_Strict):
    version: Literal[1]
    files: list[ScanFile]


# --- FirmSiftExport.java ------------------------------------------------------------------


class GhidraFunction(_Strict):
    entry: str
    name: str | None
    name_source: str
    size: int = Field(ge=0)
    thunk_of: str | None
    seed: bool
    mips16: bool = False
    indirect_sites: list[str] = Field(max_length=MAX_ITEMS)
    address_refs: int = Field(ge=0)
    address_ref_sources: list[str] = Field(max_length=32)


class GhidraStats(_Strict):
    call_sites_direct: int = Field(ge=0)
    call_sites_computed_resolved: int = Field(ge=0)
    call_sites_unresolved: int = Field(ge=0)
    seeds: int = Field(ge=0)
    mips16_functions: int = Field(default=0, ge=0)
    seeds_without_function: int = Field(ge=0)


class GhidraProgram(_Strict):
    schema_: Literal[1] = Field(alias="schema")
    path: str
    sha256: str
    language: str
    compiler: str
    image_base: str
    externals: list[str] = Field(max_length=MAX_ITEMS)
    entry_points: list[str] = Field(max_length=MAX_ITEMS)
    functions: list[GhidraFunction] = Field(max_length=MAX_ITEMS)
    edges: list[tuple[str, str, Literal["call", "computed", "tail"]]] = Field(max_length=MAX_ITEMS)
    stats: GhidraStats
