"""Combine FirmSift's ELF facts and Ghidra's program into one :class:`BinaryAnalysis`.

Pure functions (no Docker, no database), so the rules are unit-tested directly:

- Addresses are converted to the file's own ELF virtual addresses. Ghidra loads an image
  linked at 0 (a MIPS ``.so``) at 0x10000; the shift is ``image_base - load_base``.
- A function is **address-taken** when code or data refers to its entry (a Ghidra
  reference, or an aligned word in loaded memory holding the entry), except for
  linkage: the headers, the dynamic symbols, the global MIPS GOT and ``.got.plt`` (each
  import's slot points at its PLT stub). A local GOT word or another data word pointing at
  a function (the reader's ``got``, ``data`` and ``const`` code pointers) counts. When Ghidra capped
  the reference list, the function counts as address-taken (the safe side).
- **Roots** are where execution can start without a call FirmSift sees: the ELF entry,
  init/fini code and exported functions.
- Imports and exports come from the dynamic symbols, not from Ghidra. Ghidra's external
  functions are compared with the function (non-object) imports, and a difference is
  reported as a limit.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Literal

from firmsift.binary.raw import GhidraProgram, ScanFile
from firmsift.schemas import AnalysisStatus, BinaryAnalysis, BinaryFunction, CallEdge, ElfFacts

LINKAGE = frozenset({"headers", "dynsym", "got.global", "got.plt"})
RootReason = Literal["entry", "init", "export"]
ROOT_REASONS: tuple[RootReason, ...] = ("entry", "init", "export")
NameSource = Literal["export", "symbol", "thunk", "analysis", "none"]


def _int(value: str) -> int:
    return int(value, 16)


def elf_facts(scan: ScanFile) -> ElfFacts | None:
    if scan.type is None or scan.machine is None or scan.bits is None or scan.endian is None:
        return None
    return ElfFacts(
        type=scan.type,
        machine=scan.machine,
        bits=scan.bits,
        endian=scan.endian,
        entry=scan.entry or "0x0",
        interpreter=scan.interpreter,
        linkage=scan.linkage,
        needed=scan.needed,
        soname=scan.soname,
        rpath=scan.rpath,
        load_base=scan.load_base,
        section_headers=bool(scan.section_headers),
        mips16=bool(scan.mips16),
        modinfo=scan.modinfo,
    )


def imports_exports(symbols: Iterable[object]) -> tuple[list[str], list[str]]:
    imports, exports = set(), set()
    for s in symbols:
        name, defined = getattr(s, "name", ""), getattr(s, "defined", False)
        if not name:
            continue
        if not defined:
            imports.add(name)
        elif getattr(s, "bind", "") in ("global", "weak") and getattr(s, "type", "") in (
            "func",
            "object",
            "ifunc",
        ):
            exports.add(name)
    return sorted(imports), sorted(exports)


def empty(
    sha256: str,
    analyzer: str,
    status: AnalysisStatus,
    kind: Literal["userland", "kernel_module"],
    scan: ScanFile | None,
    limits: list[str],
    seconds: float | None = None,
) -> BinaryAnalysis:
    """An analysis with no functions: not an ELF, or the analyser failed or timed out."""
    imports, exports = imports_exports(scan.dynsym if scan else [])
    return BinaryAnalysis(
        schema_version=1,
        sha256=sha256,
        analyzer=analyzer,
        status=status,
        kind=kind,
        elf=None if scan is None else elf_facts(scan),
        imports=imports,
        exports=exports,
        functions=[],
        edges=[],
        stats={},
        limits=[*(scan.limits if scan else []), *limits],
        seconds=seconds,
    )


def module_analysis(sha256: str, analyzer: str, scan: ScanFile) -> BinaryAnalysis:
    """A kernel module from its ``.symtab``: functions and the kernel symbols it uses."""
    if scan.error:
        return empty(sha256, analyzer, AnalysisStatus.NOT_ELF, "kernel_module", None, [scan.error])
    imports, exports = imports_exports(scan.symtab)
    functions = [
        BinaryFunction(
            address=s.value,
            name=s.name,
            name_source="symbol",
            size=s.size,
            thunk_of=None,
            roots=["export"] if s.name in exports else [],
            address_taken=False,
            indirect_sites=[],
        )
        for s in scan.symtab
        if s.defined and s.type == "func"
    ]
    functions.sort(key=lambda f: (f.name or "", f.address))
    return BinaryAnalysis(
        schema_version=1,
        sha256=sha256,
        analyzer=analyzer,
        status=AnalysisStatus.OK,
        kind="kernel_module",
        elf=elf_facts(scan),
        imports=imports,
        exports=exports,
        functions=functions,
        edges=[],
        stats={"functions": len(functions), "imports": len(imports), "exports": len(exports)},
        limits=[
            *scan.limits,
            "kernel module: symbols only, no call graph; function addresses are offsets"
            " within their section",
        ],
        seconds=None,
    )


def _name(
    raw_name: str | None, raw_source: str, thunk: bool, export: str | None
) -> tuple[str | None, NameSource]:
    if export:
        return export, "export"
    if raw_name is None:
        return None, "none"
    if thunk:
        return raw_name, "thunk"
    return raw_name, "symbol" if raw_source == "IMPORTED" else "analysis"


def userland_analysis(
    sha256: str,
    analyzer: str,
    scan: ScanFile,
    program: GhidraProgram,
    seconds: float | None = None,
    extra_limits: Iterable[str] = (),
) -> BinaryAnalysis:
    delta = _int(program.image_base) - (_int(scan.load_base) if scan.load_base else 0)

    def elf(addr: str) -> str:
        return f"{_int(addr) - delta:#x}"

    ranges = [(r.kind, _int(r.start), _int(r.end)) for r in scan.linkage_ranges]

    def linkage(addr: str) -> bool:
        a = _int(addr)
        return any(kind in LINKAGE and lo <= a < hi for kind, lo, hi in ranges)

    exported = {
        _int(s.value): s.name for s in scan.dynsym if s.defined and s.type in ("func", "ifunc")
    }
    # Bit 0 of a MIPS16e code pointer selects the ISA; Ghidra's function starts at the even
    # address.
    pointers: dict[int, list[str]] = {}
    for a, why in scan.code_pointers.items():
        pointers.setdefault(_int(a) & ~1, []).extend(why)

    functions = []
    for f in program.functions:
        address = elf(f.entry)
        sources = [elf(s) for s in f.address_ref_sources]
        reasons = pointers.get(_int(address), [])
        taken = (
            f.address_refs > len(sources)
            or any(not linkage(s) for s in sources)
            or any(r in reasons for r in ("got", "data", "const"))
        )
        thunk_of = None
        if f.thunk_of is not None:
            thunk_of = elf(f.thunk_of) if f.thunk_of.startswith("0x") else f"import:{f.thunk_of}"
        name, source = _name(
            f.name, f.name_source, thunk_of is not None, exported.get(_int(address))
        )
        functions.append(
            BinaryFunction(
                address=address,
                name=name,
                name_source=source,
                size=f.size,
                thunk_of=thunk_of,
                roots=[r for r in ROOT_REASONS if r in reasons],
                address_taken=taken,
                indirect_sites=[elf(s) for s in f.indirect_sites],
                mips16=f.mips16,
            )
        )
    functions.sort(key=lambda fn: _int(fn.address))

    edges = sorted(
        {
            (elf(caller), callee if callee.startswith("import:") else elf(callee), kind)
            for caller, callee, kind in program.edges
        },
        key=lambda e: (_int(e[0]), e[1], e[2]),
    )
    imports, exports = imports_exports(scan.dynsym)

    limits = [*scan.limits, *extra_limits]
    if scan.linkage == "static":
        limits.append(
            "statically linked: library code inside is not identified (no MIPS/musl function"
            " ID database); Phase 2's version banners are the only evidence for it"
        )
    indirect = sum(len(f.indirect_sites) for f in functions)
    taken_n = sum(f.address_taken for f in functions)
    if indirect:
        limits.append(
            f"{indirect} indirect call site(s) unresolved: each, like every call to an import,"
            f" is assumed to call any of the {taken_n} address-taken function(s)"
        )
    if scan.mips16:
        m32 = sum(not f.mips16 for f in functions)
        limits.append(
            f"MIPS16e file: {m32} of {len(functions)} function(s) decoded as MIPS32; outside"
            " the start code these are usually misdecoded bytes. Unreachable verdicts in"
            " MIPS16e code are not yet checked against ground truth (Phase 5)"
        )
    if program.stats.seeds_without_function:
        limits.append(
            f"{program.stats.seeds_without_function} code pointer(s) from the ELF reader did"
            " not become functions in Ghidra"
        )
    # Ghidra makes no external location for data imports (stderr, __stack_chk_guard) in
    # these files, and names an unresolvable one EXT_FUN_<address>: compare functions only.
    externals = {e for e in program.externals if not e.startswith("EXT_FUN_")}
    function_imports = {
        s.name for s in scan.dynsym if s.name and not s.defined and s.type != "object"
    }
    if externals != function_imports:
        only_ghidra = sorted(externals - function_imports)[:10]
        only_elf = sorted(function_imports - externals)[:10]
        limits.append(
            f"Ghidra's function imports differ from the dynamic symbols: only Ghidra"
            f" {only_ghidra}, only ELF {only_elf}"
        )

    stats = {
        "functions": len(functions),
        "named": sum(f.name is not None for f in functions),
        "thunks": sum(f.thunk_of is not None for f in functions),
        "roots": sum(bool(f.roots) for f in functions),
        "address_taken": taken_n,
        "edges": len(edges),
        "indirect_sites": indirect,
        "imports": len(imports),
        "exports": len(exports),
        **program.stats.model_dump(),
    }
    return BinaryAnalysis(
        schema_version=1,
        sha256=sha256,
        analyzer=analyzer,
        status=AnalysisStatus.OK,
        kind="userland",
        elf=elf_facts(scan),
        imports=imports,
        exports=exports,
        functions=functions,
        edges=[CallEdge(caller=c, callee=t, kind=k) for c, t, k in edges],
        stats=stats,
        limits=limits,
        seconds=seconds,
    )
