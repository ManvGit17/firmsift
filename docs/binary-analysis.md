# Binary analysis: hand-check and corpus measurements

Decisions are in [ADR 0007](adr/0007-binary-analysis.md). Every number below comes from a test in `tests/` or from a report that `eval/binary_measure.py` wrote under [eval/reports/](../eval/reports/); the report file is named next to each table.

## 1. Hand-check on binaries compiled here

`tests/fixtures/binaries/` holds two small C programs, built for `mips-linux-musleabi` by zig 0.17.1 as a PIC executable and a shared library. Each also comes as an sstripped copy, the way OpenWrt ships binaries ([README](../tests/fixtures/binaries/README.md)). The truth in `expected.json` was written by hand from the C source.

| Fact | Executable (`callgraph`, both variants) | Library (`libcg.so`, both variants) |
|---|---|---|
| Imports | `__libc_start_main`, `_fini`, `_init`, `cg_entry`, `printf`, `strcpy` | `strcpy`, `strlen` |
| Exports | none | `cg_entry`, `cg_unused_export` |
| Call edges | `main → a`, `a → b`; `main` calls `cg_entry`, `printf`, `strcpy` | `cg_entry → helper`; calls `strcpy`, `strlen` |
| Indirect call sites | 1 in `main` (through a table of `d`, `e`) | none |
| Address-taken | `d`, `e` (the table), `main` (handed to `__libc_start_main`) | none |
| Reachable | `main`, `a`, `b`, `d`, `e` | all three (exports are roots) |
| Unreachable | `c` (never called, address never taken) | none |

`tests/test_ghidra.py::test_fixtures_match_hand_written_truth` runs the real Ghidra image on all four files and checks every row above, at the addresses in `expected.json`. `test_fixture_runs_are_deterministic` runs it twice and compares the results. The sstripped executable is the hard case: Ghidra alone never finds `main`. The reader's `got` code pointer and the pre-script seed are what make the row pass. `tests/test_elfscan.py` checks the reader's own facts on the same files, a MIPS16e start-code constant on a patched copy, a crafted kernel module, and 400 randomly corrupted files.

## 2. Corpus: the two OpenWrt images (mode `matched`)

Reports: `eval/reports/binary-openwrt-19.07.10-archer-c7-v2.json` and `…-24.10.8-…json`, with `-repeat` copies from a second, identical run. The analysed files are the ELF files of components with at least one `exact`/`in_range` CVE.

| | OpenWrt 19.07.10 | OpenWrt 24.10.8 |
|---|---|---|
| ELF files analysed | 75: 12 userland, 63 kernel modules | 77: 7 userland, 70 kernel modules |
| Status | 75 ok | 77 ok |
| Ghidra run (one container, all userland files) | 179 s (repeat: 148 s) | 107 s (repeat: 101 s) |
| Peak container memory (cgroup `memory.peak`; limit 4 GB, heap 2,560 MB) | 1.38 GB | 1.23 GB |
| Userland functions | 10,164 | 6,655 |
| Call sites | 42,319 | 25,123 |
| of which unresolved (indirect) | 1,420 (3.4 %) | 875 (3.5 %) |
| Seeds that did not become functions | 166 | 90 |
| Files whose Ghidra function imports match the reader's | 11 of 12 | 7 of 7 |
| Kernel modules: defined functions / undefined symbols | 1,706 / 2,185 | 2,076 / 2,665 |

Per userland file, 19.07.10 (`unreach` = functions not reachable from the entry, init/fini or exports, after the over-approximation):

| File | MIPS16e | Functions (MIPS16e) | Imports | Call sites | GOT-resolved | Unresolved | Address-taken | Reachable | Unreachable | Reached only via indirect |
|---|---|---|---|---|---|---|---|---|---|---|
| bin/busybox | yes | 1,775 (1,447) | 320 | 8,743 | 360 | 41 | 342 | 1,143 | 632 | 1,135 |
| lib/libc.so | no | 1,951 (0) | 0 | 7,978 | 3,901 | 64 | 864 | 1,942 | 9 | 92 |
| lib/libgcc_s.so.1 | no | 234 (0) | 17 | 538 | 360 | 30 | 17 | 201 | 33 | 5 |
| usr/bin/lua | yes | 111 (8) | 51 | 120 | 69 | 48 | 13 | 20 | 91 | 9 |
| usr/lib/libjson-c.so.2.0.2 | yes | 220 (98) | 51 | 248 | 162 | 86 | 89 | 128 | 92 | 27 |
| usr/lib/liblua.so.5.1.5 | yes | 1,038 (559) | 120 | 2,715 | 2,333 | 380 | 676 | 814 | 224 | 569 |
| usr/lib/pppd/2.4.7/rp-pppoe.so | yes | 123 (17) | 61 | 218 | 123 | 95 | 36 | 48 | 75 | 33 |
| usr/sbin/dnsmasq | yes | 936 (505) | 160 | 3,741 | 175 | 21 | 278 | 616 | 320 | 609 |
| usr/sbin/dropbear | no | 684 (0) | 172 | 2,957 | 195 | 53 | 73 | 317 | 367 | 310 |
| usr/sbin/fw_printenv | yes | 142 (75) | 50 | 327 | 51 | 5 | 10 | 44 | 98 | 37 |
| usr/sbin/pppd | yes | 1,198 (599) | 139 | 2,872 | 154 | 244 | 643 | 921 | 277 | 629 |
| usr/sbin/wpad | yes | 1,752 (1,562) | 175 | 11,862 | 377 | 353 | 472 | 1,394 | 358 | 1,387 |

24.10.8:

| File | MIPS16e | Functions (MIPS16e) | Imports | Call sites | GOT-resolved | Unresolved | Address-taken | Reachable | Unreachable | Reached only via indirect |
|---|---|---|---|---|---|---|---|---|---|---|
| bin/busybox | yes | 1,848 (1,508) | 331 | 8,873 | 364 | 61 | 357 | 1,193 | 655 | 1,187 |
| lib/libc.so | no | 1,971 (0) | 0 | 8,409 | 4,786 | 203 | 927 | 1,962 | 9 | 91 |
| lib/libgcc_s.so.1 | no | 249 (0) | 18 | 646 | 425 | 29 | 21 | 215 | 34 | 4 |
| usr/lib/libmbedcrypto.so.3.6.6 | no | 1,530 (0) | 38 | 4,550 | 1,345 | 251 | 1,190 | 1,463 | 67 | 571 |
| usr/lib/libmbedtls.so.3.6.6 | no | 557 (0) | 113 | 1,544 | 665 | 241 | 218 | 352 | 205 | 44 |
| usr/lib/libmbedx509.so.3.6.6 | no | 337 (0) | 83 | 724 | 488 | 87 | 135 | 184 | 153 | 70 |
| usr/sbin/fw_printenv | yes | 163 (86) | 60 | 377 | 58 | 3 | 13 | 45 | 118 | 39 |

## 3. What the measurements show

1. **The MIPS GOT is resolved.** Unresolved call sites are 3.4–3.5 % of all call sites. In the libraries, where PIC code calls through the GOT, most calls are GOT-resolved (libc 19.07.10: 3,901 of 7,978). Binary analysis's plan made this the first thing to check, because otherwise almost every call would count as indirect.
2. **The independent import check agrees.** On 18 of 19 userland files, Ghidra's external functions are exactly the reader's function imports. The exception is `rp-pppoe.so`, a pppd plugin that imports pppd's own functions and variables. Ghidra makes no external for some of them, and the file carries that limit.
3. **MIPS16e is the main obstacle.** Most of these files contain MIPS16e code (the "MIPS16e" column), and in an sstripped file nothing marks where it starts. The first corpus run made this visible. It had no MIPS16e handling and no data-pointer seeds, and almost every function in busybox, dnsmasq and wpad came out unreachable. That run's report was overwritten; the fixes and the reasons for them are in ADR 0007. With MIPS16e seeds in `ISA_MODE`, data and rodata pointers, and the start-code constant, most functions in those files are MIPS16e and reachable. The functions decoded as MIPS32 in a MIPS16e file are suspect: outside the start code they are usually misdecoded MIPS16e bytes, and each such file says how many it has.
4. **The over-approximation does most of the work.** In busybox, dnsmasq and wpad, almost every reachable function is reached only through an indirect site or an import call (the last column). Their applet and handler tables are reached that way, so this is expected. It also shows how little a direct call graph alone would say about them.
5. **Unreachable is not yet "proved dead" in MIPS16e code.** busybox keeps 632 unreachable functions (19.07.10). They may be dead code, misdecoded fragments, or code reached through a pointer FirmSift still misses; only ground truth can tell them apart. The reachability filter measures that on OpenWrt's fix history before any CVE is dropped as unreachable in MIPS16e code. In plain MIPS32 files (libc, libgcc_s, dropbear, mbedTLS) the analysis rests on the same rules the fixtures check.
6. **Cost.** One Ghidra container analyses an image's selected files in 1.5–3 minutes, with a peak of about 1.4 GB, far inside the 6 GB budget. A second job on the same files is served from the cache (`tests/test_pipeline.py::test_analysis_stage_on_sample`).
7. **Repeatability.** 24.10.8's two runs gave identical numbers. In 19.07.10's, everything matched except wpad: 11,862 vs 11,540 call sites and 1,394 vs 1,392 reachable functions. Ghidra's analysis of a large binary isn't strictly deterministic. The fixtures are, and the test checks that.

## 4. Deviations from the binary analysis plan

- **No `llvm-readelf`**: zig 0.17.1 doesn't ship it. FirmSift's own reader (`elfscan.py`) is the independent source for imports and exports instead, and is tested on its own.
- **No separate `ksyms.py`**: kernel modules are read by the same reader.
- **Seeding before analysis** (a pre-script) was added. Seeding after analysis found `main`, but left its GOT calls unresolved.
- **The sstrip helper** zeroes the section-header fields and cuts the file after the last segment. OpenWrt's `sstrip` also drops trailing zero bytes, and the reader tolerates that (`test_trailing_zeros_cut_by_sstrip`).
