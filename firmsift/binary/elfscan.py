"""Read ELF facts Ghidra doesn't report, from inside the sandbox (ADR 0007).

Runs as ``python3 -I elfscan.py <extract dir> <relative path>...`` in the pinned unblob image
under the same isolation as the walker: no network, read-only, non-root. Standard library
only. It prints one JSON document with, per file:

- the ELF header facts (type, machine, endianness, entry);
- from the dynamic segment, which OpenWrt's sstrip keeps: DT_NEEDED, SONAME, RPATH/RUNPATH,
  the dynamic symbols (counted from DT_MIPS_SYMTABNO, DT_HASH or DT_GNU_HASH, because there
  are no section headers), DT_INIT/DT_FINI and the init/fini arrays;
- ``linkage_ranges``: where references to a function are linkage (headers, dynamic symbols,
  MIPS GOT and .got.plt), so the host can tell them from code or data taking its address;
- ``code_pointers``: the entry, init/fini, exported functions, local GOT words and other
  words of the writable segments that point into executable memory (function-pointer
  tables), and in MIPS16e files the ``main`` pointer built by the start code, each with
  why; they seed Ghidra (``FirmSiftSeed.java``), and an odd one is MIPS16e code;
- ``load_base``: the lowest PT_LOAD address, to undo Ghidra's rebasing of images linked at 0;
- for relocatable files (kernel modules): ``.symtab`` and ``.modinfo`` from the section
  headers.

Firmware bytes are hostile: every offset is bounds-checked, every count capped, symlinks
never followed (``O_NOFOLLOW``), and a malformed file gives an ``error``, never a crash.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import struct
import sys
from collections.abc import Callable
from typing import Any

FILE_LIMIT = 64 << 20
MAX_SYMBOLS = 200_000
MAX_NAME = 512
MAX_NEEDED = 256
MAX_ARRAY = 4096
MAX_DATA_WORDS = 1 << 20  # words scanned for code pointers in the writable segments
MAX_MODINFO = 64 << 10

ET_REL, ET_EXEC, ET_DYN = 1, 2, 3
PT_LOAD, PT_DYNAMIC, PT_INTERP = 1, 2, 3
PF_X = 1
SHT_SYMTAB, SHT_STRTAB = 2, 3
DT = {
    "NULL": 0,
    "NEEDED": 1,
    "PLTGOT": 3,
    "HASH": 4,
    "STRTAB": 5,
    "SYMTAB": 6,
    "STRSZ": 10,
    "SYMENT": 11,
    "INIT": 12,
    "FINI": 13,
    "SONAME": 14,
    "RPATH": 15,
    "INIT_ARRAY": 25,
    "FINI_ARRAY": 26,
    "INIT_ARRAYSZ": 27,
    "FINI_ARRAYSZ": 28,
    "RUNPATH": 29,
    "PLTRELSZ": 2,
    "PLTREL": 20,
    "RELA": 7,
    "REL": 17,
    "RELSZ": 18,
    "JMPREL": 23,
    "MIPS_PLTGOT": 0x70000032,
    "GNU_HASH": 0x6FFFFEF5,
    "MIPS_LOCAL_GOTNO": 0x7000000A,
    "MIPS_SYMTABNO": 0x70000011,
    "MIPS_GOTSYM": 0x70000013,
}
EM_MIPS = 8
MACHINES = {8: "MIPS", 40: "ARM", 183: "AArch64", 3: "x86", 62: "x86-64", 20: "PowerPC"}
SYM_TYPES = {0: "notype", 1: "object", 2: "func", 3: "section", 4: "file", 6: "tls", 10: "ifunc"}
SYM_BINDS = {0: "local", 1: "global", 2: "weak", 10: "unique"}


class MalformedError(ValueError):
    pass


def show(raw: bytes) -> str:
    return raw[:MAX_NAME].decode("utf-8", "backslashreplace")


def read_file(root: str, rel: str) -> bytes | None:
    if rel.startswith("/") or any(part in ("", ".", "..") for part in rel.split("/")):
        return None
    path = os.path.join(os.fsencode(root), os.fsencode(rel))
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > FILE_LIMIT:
            return None
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        chunks, remaining = [], FILE_LIMIT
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


class Elf:
    def __init__(self, data: bytes) -> None:
        if data[:4] != b"\x7fELF" or len(data) < 52:
            raise MalformedError("not an ELF file")
        if data[4] not in (1, 2) or data[5] not in (1, 2):
            raise MalformedError("bad ELF ident")
        self.data = data
        self.bits = 32 if data[4] == 1 else 64
        self.end = "<" if data[5] == 1 else ">"
        if self.bits == 32:
            hdr = self.unpack("HHIIIIIHHHHHH", 16)
            (self.type, self.machine, _, self.entry, self.phoff, self.shoff, flags, _) = hdr[:8]
            self.phentsize, self.phnum, self.shentsize, self.shnum, self.shstrndx = hdr[8:]
        else:
            hdr = self.unpack("HHIQQQIHHHHHH", 16)
            (self.type, self.machine, _, self.entry, self.phoff, self.shoff, flags, _) = hdr[:8]
            self.phentsize, self.phnum, self.shentsize, self.shnum, self.shstrndx = hdr[8:]
        # EF_MIPS_ARCH_ASE_M16: the file contains MIPS16e code, whose code pointers are odd
        # (bit 0 selects the ISA). OpenWrt builds most packages this way to save space.
        self.mips16 = self.machine == EM_MIPS and bool(flags & 0x0400_0000)
        self.word = "I" if self.bits == 32 else "Q"
        self.wsize = 4 if self.bits == 32 else 8

    def unpack(self, fmt: str, offset: int) -> tuple[Any, ...]:
        try:
            return struct.unpack_from(self.end + fmt, self.data, offset)
        except struct.error:
            raise MalformedError(f"truncated at {offset:#x}") from None

    def segments(self) -> list[tuple[int, int, int, int, int, int]]:
        """(type, offset, vaddr, filesz, memsz, flags) of each program header."""
        if self.phnum == 0 or self.phnum > 512:
            return []
        out = []
        for i in range(self.phnum):
            base = self.phoff + i * self.phentsize
            if self.bits == 32:
                p_type, off, vaddr, _, filesz, memsz, flags = self.unpack("IIIIIII", base)
            else:
                p_type, flags, off, vaddr, _, filesz, memsz = self.unpack("IIQQQQQ", base)
            out.append((p_type, off, vaddr, filesz, memsz, flags))
        return out

    def vaddr_to_offset(self, vaddr: int) -> int | None:
        for p_type, off, start, filesz, _, _ in self.segments():
            if p_type == PT_LOAD and start <= vaddr < start + filesz:
                return off + (vaddr - start)
        return None

    def cstr(self, offset: int) -> str:
        if not 0 <= offset < len(self.data):
            raise MalformedError(f"string offset {offset:#x} out of range")
        end = self.data.find(b"\0", offset, offset + MAX_NAME + 1)
        return show(self.data[offset : end if end >= 0 else offset + MAX_NAME])

    def words(self, vaddr: int, count: int) -> list[int]:
        off = self.vaddr_to_offset(vaddr)
        if off is None:
            return []
        # OpenWrt's sstrip also cuts trailing zero bytes, so the end of the last segment can
        # lie past the end of the file: those words are zeros, and are left out.
        available = max(0, (len(self.data) - off) // self.wsize)
        n = min(count, MAX_ARRAY, available)
        return [self.unpack(self.word, off + i * self.wsize)[0] for i in range(n)]


def dynamic_info(elf: Elf, out: dict[str, Any]) -> None:
    dyn = next((s for s in elf.segments() if s[0] == PT_DYNAMIC), None)
    out["linkage"] = "dynamic" if dyn else "static"
    if dyn is None:
        static = {p: ["data"] for p in data_pointers(elf, [])} | {elf.entry: ["entry"]}
        out["code_pointers"] = {
            f"{p:#x}": why for p, why in sorted(static.items()) if in_exec(elf, p)
        }
        return
    entries: dict[int, list[int]] = {}
    entsize = 2 * elf.wsize
    for i in range(min(dyn[3] // entsize, 4096)):
        tag, val = elf.unpack(elf.word * 2, dyn[1] + i * entsize)
        if tag == DT["NULL"]:
            break
        entries.setdefault(tag, []).append(val)

    def one(name: str) -> int | None:
        vals = entries.get(DT[name])
        return vals[0] if vals else None

    strtab = one("STRTAB")
    str_off = None if strtab is None else elf.vaddr_to_offset(strtab)

    def dstr(val: int) -> str | None:
        return None if str_off is None else elf.cstr(str_off + val)

    out["needed"] = [s for v in entries.get(DT["NEEDED"], [])[:MAX_NEEDED] if (s := dstr(v))]
    soname = one("SONAME")
    out["soname"] = None if soname is None else dstr(soname)
    rpath = one("RUNPATH") or one("RPATH")
    out["rpath"] = None if rpath is None else dstr(rpath)
    out["init"] = [f"{v:#x}" for v in (one("INIT"), one("FINI")) if v]
    for name in ("INIT_ARRAY", "FINI_ARRAY"):
        addr, size = one(name), one(f"{name}SZ")
        if addr and size:
            out["init"] += [
                f"{v:#x}"
                for v in elf.words(addr, size // elf.wsize)
                if v not in (0, -1 & (2**elf.bits - 1))
            ]
    out["init"] = sorted(set(out["init"]))

    pltgot, local_gotno = one("PLTGOT"), one("MIPS_LOCAL_GOTNO")
    symtabno = one("MIPS_SYMTABNO")
    linkage = linkage_ranges(elf, one)
    out["linkage_ranges"] = linkage

    # Code the dynamic linker or the program can reach without a direct call: the ELF entry,
    # init/fini, exported functions, and local GOT words that point into executable memory
    # (in PIC code, a function whose address is loaded from the GOT, such as main handed to
    # __libc_start_main). Ghidra misses some of these in sstripped files, so they are passed
    # to it as seeds (ADR 0007).
    pointers: dict[int, set[str]] = {}

    def note(addrs: Any, why: str) -> None:
        for a in addrs:
            pointers.setdefault(a, set()).add(why)

    note([elf.entry], "entry")
    note((int(v, 16) for v in out["init"]), "init")
    if pltgot and local_gotno:
        note(elf.words(pltgot, local_gotno)[2:], "got")  # words 0 and 1 are reserved

    symtab = one("SYMTAB")
    count = None
    if symtab is not None and str_off is not None:
        count = symtabno or hash_count(elf, one("HASH"), one("GNU_HASH"), symtab)
        sym_off = elf.vaddr_to_offset(symtab)
        if count is None or sym_off is None:
            out["limits"].append("dynamic symbol count unknown")
        else:
            out["dynsym"] = read_symbols(elf, sym_off, min(count, MAX_SYMBOLS), str_off)
            entsize = 16 if elf.bits == 32 else 24
            linkage.append(
                {
                    "kind": "dynsym",
                    "start": f"{symtab:#x}",
                    "end": f"{symtab + min(count, MAX_SYMBOLS) * entsize:#x}",
                }
            )
            note(
                (
                    int(s["value"], 16) | (1 if s.get("mips16") else 0)
                    for s in out["dynsym"]
                    if s["defined"] and s["type"] == "func"
                ),
                "export",
            )
    # In MIPS16e files, odd words in the executable segment too (const tables such as
    # busybox's applet_main live in .rodata there), but only values above the dynamic tables,
    # so small odd integers in a library linked at 0 don't count.
    floor = max(
        [int(r["end"], 16) for r in linkage if r["kind"] in ("headers", "dynsym")]
        + [
            a + n
            for a, n in (
                (one("STRTAB"), one("STRSZ")),
                (one("REL"), one("RELSZ")),
                (one("JMPREL"), one("PLTRELSZ")),
            )
            if a is not None and n
        ],
        default=0,
    )
    note(data_pointers(elf, linkage, floor), "data")  # after the dynamic symbols' range
    if elf.mips16:
        note(entry_constants(elf), "const")
    out["code_pointers"] = {
        f"{p:#x}": sorted(why) for p, why in sorted(pointers.items()) if in_exec(elf, p)
    }


def data_pointers(elf: Elf, linkage: list[dict[str, str]], floor: int | None = None) -> list[int]:
    """Aligned words of the non-executable PT_LOAD segments whose value is a code address
    (:func:`is_code_pointer`) in an executable segment, outside the linkage ranges (GOT,
    .got.plt, dynamic symbols). In an sstripped executable Ghidra finds no function behind
    such a pointer: handler tables, callbacks. Some point at strings, because ``.rodata``
    shares the executable segment; a junk seed only adds a function, the safe side.

    In a MIPS16e file, with ``floor`` given, the executable segments' odd words at or above
    ``floor`` count too: a const table of MIPS16e function pointers sits in ``.rodata``, and
    an odd word ``00 4x xx xx`` is rare in code or text."""
    segs = elf.segments()
    exec_ranges = [(v, v + fs) for t, _, v, fs, _, fl in segs if t == PT_LOAD and fl & PF_X]
    skip = [(int(r["start"], 16), int(r["end"], 16)) for r in linkage]
    found: set[int] = set()
    budget = MAX_DATA_WORDS
    for p_type, off, start, filesz, _, flags in segs:
        rodata = bool(flags & PF_X)
        if p_type != PT_LOAD or budget <= 0 or (rodata and not (elf.mips16 and floor is not None)):
            continue
        first = (start + elf.wsize - 1) // elf.wsize * elf.wsize
        end = min(start + filesz, start + (len(elf.data) - off))  # sstrip may cut the tail
        for vaddr in range(first, end - elf.wsize + 1, elf.wsize):
            budget -= 1
            if budget < 0:
                break
            if any(lo <= vaddr < hi for lo, hi in skip):
                continue
            (w,) = elf.unpack(elf.word, off + vaddr - start)
            if rodata and (w % 2 == 0 or w < (floor or 0)):
                continue
            if is_code_pointer(elf, w) and any(lo <= w < hi for lo, hi in exec_ranges):
                found.add(w)
    return sorted(found)


def is_code_pointer(elf: Elf, w: int) -> bool:
    """4-byte aligned, or odd (MIPS16e, bit 0 set) in a file that has MIPS16e code."""
    return w % 4 == 0 or (elf.mips16 and w % 2 == 1)


def entry_constants(elf: Elf) -> list[int]:
    """Odd code addresses built by ``lui``/``addiu`` pairs in the MIPS32 start code near the
    ELF entry. musl's ``_start_c`` hands ``main`` to ``__libc_start_main`` this way, so in a
    MIPS16e program ``main`` is found nowhere else. Big-endian or little-endian MIPS32 only."""
    if elf.machine != EM_MIPS or elf.bits != 32:
        return []
    # musl's _start keeps _start_c's address in a word right after a bal: scan there too.
    starts = [elf.entry] + [
        w for w in elf.words(elf.entry, 8) if w % 4 == 0 and w != elf.entry and in_exec(elf, w)
    ]
    words = [w for s in starts for w in [*elf.words(s, 64), 0]]  # 0: no lui spans two starts
    hi: dict[int, int] = {}
    found = set()
    for w in words:
        op, rs, rt, imm = w >> 26, (w >> 21) & 31, (w >> 16) & 31, w & 0xFFFF
        if op == 0x0F:  # lui rt, imm
            hi[rt] = imm << 16
        elif op == 0x09 and rs in hi:  # addiu rt, rs, simm
            value = (hi[rs] + (imm - 0x10000 if imm & 0x8000 else imm)) & 0xFFFF_FFFF
            if value % 2 == 1 and in_exec(elf, value):
                found.add(value)
    return sorted(found)


def linkage_ranges(elf: Elf, one: Callable[[str], int | None]) -> list[dict[str, str]]:
    """Address ranges whose references to a function are linkage, not address-taking.

    The headers, the global part of the MIPS GOT (one slot per symbol from GOTSYM) and, in
    non-PIC executables, the .got.plt behind the MIPS PLT (two reserved words, then one per
    PLT relocation). The local GOT is listed too, but a local GOT word pointing at a function
    is PIC code loading that function's address, so the host counts it as address-taking.
    The caller adds the dynamic symbol table once it knows its size.
    """
    out: list[dict[str, str]] = []

    def add(kind: str, start: int, end: int) -> None:
        out.append({"kind": kind, "start": f"{start:#x}", "end": f"{end:#x}"})

    if elf.phnum and (loads := [s for s in elf.segments() if s[0] == PT_LOAD and s[1] == 0]):
        # The ELF and program headers (e_entry, PT_* addresses) when the first segment maps them.
        hdr_end = max(elf.phoff + elf.phnum * elf.phentsize, 52 if elf.bits == 32 else 64)
        add("headers", loads[0][2], loads[0][2] + hdr_end)
    pltgot, local_gotno = one("PLTGOT"), one("MIPS_LOCAL_GOTNO")
    gotsym, symtabno = one("MIPS_GOTSYM"), one("MIPS_SYMTABNO")
    if pltgot and local_gotno is not None and gotsym is not None and symtabno is not None:
        split = pltgot + local_gotno * elf.wsize
        add("got.local", pltgot, split)
        add("got.global", split, split + max(symtabno - gotsym, 0) * elf.wsize)
    mips_pltgot, pltrelsz, pltrel = one("MIPS_PLTGOT"), one("PLTRELSZ"), one("PLTREL")
    if mips_pltgot and pltrelsz:
        relsize = (2 if pltrel == DT["RELA"] else 1) * 2 * elf.wsize
        add("got.plt", mips_pltgot, mips_pltgot + (2 + pltrelsz // relsize) * elf.wsize)
    return out


def in_exec(elf: Elf, vaddr: int) -> bool:
    return any(
        p_type == PT_LOAD and flags & PF_X and start <= vaddr < start + filesz
        for p_type, _, start, filesz, _, flags in elf.segments()
    )


def hash_count(elf: Elf, hash_addr: int | None, gnu_addr: int | None, symtab: int) -> int | None:
    if hash_addr:
        off = elf.vaddr_to_offset(hash_addr)
        if off is not None:
            return int(elf.unpack("I", off + 4)[0])  # nchain == number of symbols
    if gnu_addr:
        off = elf.vaddr_to_offset(gnu_addr)
        if off is None:
            return None
        nbuckets, symoffset, bloom_size, _ = elf.unpack("IIII", off)
        buckets_off = off + 16 + bloom_size * elf.wsize
        buckets = [elf.unpack("I", buckets_off + 4 * i)[0] for i in range(min(nbuckets, 1 << 20))]
        last = max(buckets, default=0)
        if last < symoffset:
            return int(symoffset)
        chain_off = buckets_off + 4 * nbuckets
        idx = last
        while idx - symoffset < MAX_SYMBOLS:
            (h,) = elf.unpack("I", chain_off + 4 * (idx - symoffset))
            idx += 1
            if h & 1:
                return int(idx)
    return None


def read_symbols(elf: Elf, offset: int, count: int, str_off: int) -> list[dict[str, Any]]:
    out = []
    entsize = 16 if elf.bits == 32 else 24
    for i in range(1, count):  # entry 0 is the null symbol
        base = offset + i * entsize
        if elf.bits == 32:
            name, value, size, info, other, shndx = elf.unpack("IIIBBH", base)
        else:
            name, info, other, shndx, value, size = elf.unpack("IBBHQQ", base)
        label = elf.cstr(str_off + name) if name else ""
        if not label:
            continue
        out.append(
            {
                "name": label,
                "value": f"{value:#x}",
                "size": size,
                "type": SYM_TYPES.get(info & 0xF, str(info & 0xF)),
                "bind": SYM_BINDS.get(info >> 4, str(info >> 4)),
                "defined": shndx != 0,
                # STO_MIPS16: a MIPS16e function; its code pointer is value | 1
                **({"mips16": True} if elf.mips16 and other & 0xF0 == 0xF0 else {}),
            }
        )
    return out


def sections(elf: Elf) -> list[dict[str, int]]:
    if elf.shnum == 0 or elf.shnum > 4096 or elf.shoff == 0:
        return []
    out = []
    for i in range(elf.shnum):
        base = elf.shoff + i * elf.shentsize
        if elf.bits == 32:
            name, sh_type, _, _, off, size, link, _, _, entsize = elf.unpack("IIIIIIIIII", base)
        else:
            name, sh_type, _, _, off, size, link, _, _, entsize = elf.unpack("IIQQQQIIQQ", base)
        out.append(
            {
                "name": name,
                "type": sh_type,
                "offset": off,
                "size": size,
                "link": link,
                "entsize": entsize,
            }
        )
    return out


def module_info(elf: Elf, out: dict[str, Any]) -> None:
    secs = sections(elf)
    if not secs:
        out["limits"].append("no section headers")
        return
    shstr = secs[elf.shstrndx]["offset"] if elf.shstrndx < len(secs) else None
    symtab = next((s for s in secs if s["type"] == SHT_SYMTAB), None)
    if symtab and symtab["link"] < len(secs) and symtab["entsize"]:
        count = min(symtab["size"] // symtab["entsize"], MAX_SYMBOLS)
        out["symtab"] = read_symbols(elf, symtab["offset"], count, secs[symtab["link"]]["offset"])
    else:
        out["limits"].append("no .symtab")
    if shstr is None:
        return
    for s in secs:
        if elf.cstr(shstr + s["name"]) == ".modinfo":
            raw = elf.data[s["offset"] : s["offset"] + min(s["size"], MAX_MODINFO)]
            info: dict[str, str] = {}
            for item in raw.split(b"\0"):
                key, sep, value = item.partition(b"=")
                if sep and key in (b"name", b"vermagic", b"depends", b"license", b"version"):
                    info.setdefault(show(key), show(value))
            out["modinfo"] = info


def describe(root: str, rel: str) -> dict[str, Any]:
    data = read_file(root, rel)
    out: dict[str, Any] = {"path": rel, "limits": []}
    if data is None:
        out["error"] = "not a readable regular file"
        return out
    out["sha256"] = hashlib.sha256(data).hexdigest()
    try:
        elf = Elf(data)
        out.update(
            type={ET_REL: "rel", ET_EXEC: "exec", ET_DYN: "dyn"}.get(elf.type, str(elf.type)),
            machine=MACHINES.get(elf.machine, f"EM_{elf.machine}"),
            bits=elf.bits,
            endian="little" if elf.end == "<" else "big",
            entry=f"{elf.entry:#x}",
            section_headers=elf.shnum > 0,
            mips16=elf.mips16,
        )
        loads = [s[2] for s in elf.segments() if s[0] == PT_LOAD]
        # Ghidra rebases images linked at 0 (0x10000 for a MIPS .so): the host shifts the
        # addresses here by (Ghidra's image_base - load_base) to compare the two.
        out["load_base"] = f"{min(loads):#x}" if loads else None
        interp = next((s for s in elf.segments() if s[0] == PT_INTERP), None)
        out["interpreter"] = None if interp is None else elf.cstr(interp[1])
        if elf.type == ET_REL:
            module_info(elf, out)
        else:
            dynamic_info(elf, out)
            if not out["section_headers"]:
                out["limits"].append("no section headers: dynamic symbols only")
    except MalformedError as exc:
        out["error"] = str(exc)
    except (ValueError, IndexError, OverflowError) as exc:  # hostile bytes never crash the run
        out["error"] = f"malformed: {type(exc).__name__}"
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("root", help="the unblob extract directory")
    parser.add_argument("paths", nargs="*", help="files relative to root")
    args = parser.parse_args(argv)
    result = {"version": 1, "files": [describe(args.root, p) for p in args.paths]}
    json.dump(result, sys.stdout, separators=(",", ":"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
