"""Remove an ELF file's section headers, as OpenWrt's sstrip does (fixture tooling).

Only the header fields are cleared and the section-header table and section names
(which sit after the last loaded segment in these small files) are cut off; the program
headers, the dynamic segment and the code are untouched. Usage: sstrip.py IN OUT
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path


def sstrip(data: bytes) -> bytes:
    if data[:4] != b"\x7fELF" or data[4] != 1:
        raise ValueError("expects a 32-bit ELF file")
    end = "<" if data[5] == 1 else ">"
    (phoff,) = struct.unpack_from(end + "I", data, 28)
    phentsize, phnum = struct.unpack_from(end + "HH", data, 42)
    last = max(phoff + phnum * phentsize, 52)
    for i in range(phnum):
        _, offset, _, _, filesz = struct.unpack_from(end + "IIIII", data, phoff + i * phentsize)
        last = max(last, offset + filesz)
    out = bytearray(data[:last])
    struct.pack_into(end + "I", out, 32, 0)  # e_shoff
    struct.pack_into(end + "HHH", out, 46, 0, 0, 0)  # e_shentsize, e_shnum, e_shstrndx
    return bytes(out)


if __name__ == "__main__":
    Path(sys.argv[2]).write_bytes(sstrip(Path(sys.argv[1]).read_bytes()))
