# binary analysis fixture binaries

Small MIPS programs whose call graph is known by construction, for checking the binary
analysis (`firmsift/binary/`, ADR 0007) against ground truth. They are our own code, not
firmware.

| File | What | SHA-256 |
|---|---|---|
| `callgraph` | executable, MIPS32 big-endian, musl, soft float, PIC, with `.symtab` | `bb41b29196befcf0e856b50f4e24cbb07c44137f94c8e047355e47a314bbdb3c` |
| `callgraph.sstripped` | the same with section headers removed, as OpenWrt ships binaries | `d357337294b042b27548b6ec23892aa028b591b468f2bdf195b4ccd07deb6219` |
| `libcg.so` | shared library (`SONAME libcg.so`) the executable links to | `ea60b5989ee48755478934849818858072d3f3060d1aad004ae147855f93203c` |
| `libcg.sstripped.so` | the same, sstripped | `ab89e78263bb9eb52b2c6d19e6f4446526824e98fe3feb28e8decde4135eb770` |

- `src/callgraph.c` and `src/libcg.c` are the sources. Their header comments describe the
  structure: direct calls `main → a → b`, an unreferenced `c`, `d` and `e` reachable only
  through a function-pointer table, imports from libc and libcg, and an unused export.
- `expected.json` is the truth, written by hand from the sources. The addresses come from
  the unstripped files' symbol tables.
- `build.sh` rebuilds everything with zig 0.17.1 (`zig cc -target mips-linux-musleabi -O1
  -g0 -fPIC`). The zig tarball is SHA-256-checked; the compiler runs in a pinned
  `python:3.12-slim` container with `--network none`. Rebuilding gives byte-identical files
  (checked 2026-12-06).
- `sstrip.py` removes the section headers the way OpenWrt's `sstrip` does: it zeroes
  `e_shoff`/`e_shnum`/`e_shentsize`/`e_shstrndx` and cuts the file after the last segment.

The executable is PIC like OpenWrt 24.10's PIE binaries. That's the hard case: with no
section headers, Ghidra alone never finds `main`, because it is reached only through a GOT
pointer handed to `__libc_start_main`. FirmSift's ELF reader lists such code pointers, and
`FirmSiftSeed.java` turns them into functions before Ghidra's analysis runs.

The tests never compile anything: they use the committed files.
