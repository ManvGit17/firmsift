"""Read name tables from firmware files, from inside the sandbox (ADR 0008).

Runs as ``python3 -I strscan.py <extract dir> <relative path>...`` in the pinned unblob
image under the same isolation as the walker and the ELF reader. Standard library only.
Prints one JSON document with, per file:

- ``symbol_names``: the names in long runs of NUL-separated identifiers. In a raw kernel
  image without kallsyms this is ``__ksymtab_strings``, the names of every exported symbol;
- ``applets``: BusyBox's applet-name table (``[``, ``[[``, then the names in sorted order),
  when the file contains one.

Firmware bytes are hostile: the file size and every count are capped, symlinks are never
followed, and nothing in the file is interpreted beyond matching these byte patterns.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from typing import Any

FILE_LIMIT = 64 << 20
MIN_RUN = 200  # identifiers in a row before a run counts as a symbol table
MAX_NAMES = 100_000
MAX_APPLETS = 1000
_RUN = re.compile(rb"(?:[A-Za-z_][A-Za-z0-9_]{1,127}\x00){%d,}" % MIN_RUN)
_APPLET = re.compile(rb"[a-z0-9][a-z0-9_.\-]{0,31}|\[\[?")
_APPLET_TABLE = re.compile(rb"\x00\[\x00\[\[\x00")


def read_file(root: str, rel: str) -> bytes | None:
    if rel.startswith("/") or ".." in rel.split("/"):
        return None
    try:
        fd = os.open(f"{root}/{rel}", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > FILE_LIMIT:
            return None
        chunks = []
        while chunk := os.read(fd, 1 << 20):
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def symbol_names(data: bytes) -> list[str]:
    names: set[str] = set()
    for m in _RUN.finditer(data):
        for raw in m.group().split(b"\x00"):
            if raw:
                names.add(raw.decode("ascii"))
                if len(names) >= MAX_NAMES:
                    return sorted(names)
    return sorted(names)


def applets(data: bytes) -> list[str] | None:
    """BusyBox keeps applet names NUL-separated and sorted, starting with ``[`` and ``[[``."""
    m = _APPLET_TABLE.search(data)
    if m is None:
        return None
    out: list[str] = []
    pos = m.start() + 1
    while len(out) < MAX_APPLETS:
        end = data.find(b"\x00", pos, pos + 33)
        if end <= pos:
            break
        name = data[pos:end]
        if not _APPLET.fullmatch(name) or (out and name.decode() < out[-1]):
            break
        out.append(name.decode())
        pos = end + 1
    return out if len(out) >= 3 else None


def describe(root: str, rel: str) -> dict[str, Any]:
    data = read_file(root, rel)
    if data is None:
        return {"path": rel, "error": "not a readable regular file"}
    return {"path": rel, "symbol_names": symbol_names(data), "applets": applets(data)}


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
