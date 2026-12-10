# ADR 0008: The reachability filter (is the vulnerable code shipped, and reachable?)

- Status: accepted
- Date: 2026-12-06
- Code: `firmsift/reachability/`, `firmsift/store/verdicts.py`, `firmsift/store/migrations/005_cve_verdicts.sql`, `eval/filter_measure.py`
- Numbers and hand-check: [docs/reachability.md](../reachability.md)

## Context
CVE matching lists, per job, every (component, CVE) pair whose NVD configuration matches. Binary analysis adds per-binary facts: imports, exports, functions, call graphs and kernel-module symbols. The reachability filter decides, for each **version-matched** (`exact`/`in_range`) pair, whether the vulnerable code is in the image and reachable. Every verdict carries its evidence and a confidence. The safety rule: only what is shown absent or unreachable is downgraded; everything else is kept.

Facts checked before building (2026-12-06):
- **The kernel is most of the work.** The `linux` and `linux-backports` components hold 99% of version-matched pairs: 10,380 of 10,484 on OpenWrt 19.07.10 and 1,901 of 1,925 on 24.10.8.
- **Neither shipped kernel can describe itself.** Both images' kernels have no kallsyms and no embedded config (`IKCFG_ST`). They do keep the string table of their exported symbols: 5,681 names in 4.14.275 and 7,134 in 6.6.144.
- **The kernel CNA's records name files, not functions.** In vulns.git, `containers.cna.affected[].programFiles` lists the files each fix touched. The fix commits are the `lessThan` bounds with `versionType: "git"`.
- **Userland has few fix links.** Of 100 userland CVEs on 19.07.10, 47 have a fix-commit link in NVD's references; on 24.10.8 it is 12 of 24.
- **Prior art.** Filtering kernel CVEs by build configuration is established, and FirmSift credits it:
  - bitvex;
  - the Yocto Project's `sbom-cve-check`;
  - a KubeCon India 2026 talk;
  - Miraxia's config-based matching.

  FirmSift's kernel tier uses the same idea. What is new is that FirmSift has no `.config` from the image: it rebuilds one from OpenWrt's published configuration and checks it against the image's own exported symbols. The userland tiers and the recall measurement are where FirmSift's contribution lies.

Decided with the user (2026-12-06):
- kernel: configuration plus Makefiles;
- fix data: vulns.git plus userland fix commits;
- userland: only names FirmSift can see. No reference builds and no code-similarity matching.

## Decisions

| Decision | Reason |
|---|---|
| **Verdicts**, one per (job, component, CVE), stored in `cve_verdicts` (primary key `job_id, bom_ref, cve_id`) with tier, confidence, fix-data source, evidence (JSON) and `filter_version`. Downgraded: `not_built` (tier 1), `unused` (tier 1), `absent` (tier 2), `unreachable` (tier 3). Kept: `present` (tier 4), `reachable` (tier 4), `undecided`. Only version-matched pairs get one; the others keep no verdict and stay on the list. | The verdict and its evidence are data the analyst and the LLM writer can cite. |
| **All or nothing.** A CVE is downgraded only when *every* file or function its fix touched points the same way. One built file keeps it (`present`); one file FirmSift can't decide keeps it (`undecided`). | The safety rule. Mixed evidence is never averaged. |
| **Reference data** is public, fetched on the host by `make refdata` (like `nvd-sync`) into `~/firmsift-data/refdata/`, over HTTPS from an allowlist, with size caps. Every download is checked against a hash its source publishes and recorded in `manifest.json`: URL, SHA-256, size, date, commit. The data: the OpenWrt tree at the release tag (shallow, sparse); the Linux and backports tarballs OpenWrt pins; vulns.git at a recorded commit; and the userland fix diffs from NVD's references. Only derived indexes are kept; tarballs are deleted after indexing. Tarballs are decompressed in the unblob container, and nothing is executed. | Reproducible inputs, as with the NVD snapshot (ADR 0006). |
| **The kernel's configuration is rebuilt** from OpenWrt's `target/linux/generic/config-<series>`, the target's and the subtarget's config files, merged in that order (later wins, as in OpenWrt's `kconfig.pl`). A kmod's `KCONFIG` values count as *possibilities*: a symbol only kmods set to `m` is `m`, anything else is unknown. OpenWrt build options (`KERNEL_*` in `Config-kernel.in`, `netfilter.mk`, `kernel-defaults.mk`) count as unknown. Kconfig is indexed so that `# … is not set` is trusted only for a symbol with an unconditional prompt and no `select` that could turn it on. | A release build's config depends on choices the image doesn't record. Treating anything uncertain as unknown keeps the error on the safe side. |
| **A Kbuild evaluator** (`kbuild.py`) decides whether `dir/x.c` is compiled. It looks for `x.o` in `obj-*`/composite lists, follows each parent directory up to the arch Makefile and `Platform` files, and understands `ifeq`/`ifdef`/`else`/`include`. Anything it can't evaluate (`$(foreach`, `$(eval`, Makefiles an OpenWrt patch changes) is unknown. | The CNA gives files; a file's build state is what the configuration decides. |
| **Kernel verdicts**: `not_built` when every touched program file is (a) under another `arch/`, `tools/`, `Documentation/`, `samples/` or `scripts/`, (b) behind a CONFIG that is `n`, or (c) built only as a module whose `.ko` is not in the image. `absent` when every touched file is missing from the source tree *and* the CNA's own version data lists this version as unaffected. `present` when any touched file is built in or in a shipped module. Headers and other non-compiled files are undecided. A file OpenWrt's patches add is undecided. | Each case is a fact about this image's build, not a guess about the code. |
| **Backports.** OpenWrt builds the wireless stack from the backports tarball, out of tree, so every file there is a module. A touched file not in the backports tree is `not_built` *for the backports component*; the kernel's own copy is judged under `linux`. | One CPE (`linux_kernel`) matches both components. Each is judged on its own source. |
| **Validation against the image.** `validate_exports` takes every symbol exported from exactly one source file. A file the model calls built in should have its exports among the kernel image's ksymtab strings; a file it calls not built (or built only as an unshipped module) should not. Agreement is reported per image. | The rebuilt configuration is checked against the one artefact of the real build the image keeps. |
| **Userland tiers** (`userland.py`), using only names FirmSift can see (dynamic symbols, DT_NEEDED, SONAME, BusyBox's applet table, installed packages, binary analysis's call graphs). First match wins: (1) `not_built` for parts of a component the image doesn't ship (U-Boot's bootloader when only `fw_printenv` ships, a ppp tool or plugin not installed, an OpenWrt project not installed); (2) `unused` when the component is only libraries, no ELF needs their SONAME and no ELF imports `dlopen`; (3) `absent` for a BusyBox applet missing from the binary's table; (4) for library functions located by export name: imported by another file → `reachable`; else, with no `dlsym` user, judged on the library's call graph from the exports others import plus init code, with binary analysis's over-approximation of indirect calls: not reached → `unreachable` (tier 3, `medium`). | A stripped binary keeps only these names. Internal functions are unnamed, so a fix touching only those is `undecided`, never guessed. |
| **Fix data** (`fixes.py`), bucketed per pair: `kernel_files` (vulns.git), `fix_diff` (functions from hunk headers and changed bodies of the upstream fix diff), `description` (identifiers written `foo()` in the NVD description, and `X applet` for BusyBox), `none`. A diff is used only if it comes from the component's **own upstream repository**. | NVD's references for one CVE often link other projects' fixes. Dropbear's Terrapin CVE links fixes in other SSH projects. |
| **Sandbox readers.** The existing ELF reader gives every rootfs ELF file's linkage facts. A new stdlib reader, `strscan.py` (`python3 -I`, in the unblob image, the job volume read-only, `O_NOFOLLOW`), reads the kernel image's exported-name table and BusyBox's applet table. | Same rules as all firmware parsing (ADR 0004). The kernel image isn't an ELF file, hence a second reader. |
| **Pipeline.** Job state `filtering` after `analyzing` (migration 005). `FIRMSIFT_FILTER=on` (default) or `off`, which stores no verdicts and is the test default. **A filter error never fails the job**: all its pairs become `undecided`, and the summary records why. Missing reference data gives `undecided` plus a limit saying "run `make refdata`". `summary.filter` holds counts per verdict, tier, confidence, fix-data source and component, the kernel validation, and the limits. | The filter can only add information; it must never cost the SBOM or the CVE list. |
| **API and CLI.** `GET /jobs/{id}/cves` gains `verdict`, `tier` and `confidence` per item, `summary.filter`, and the query filters `?verdict=` and `?kept=`. `firmsift filter <job>` re-runs the filter and writes `<sha256>.filtered.csv`; `firmsift explain <job> <cve>` prints the evidence. `make refdata`, `make filter`, `make explain`. | The same shape as earlier stages. |

## Deviations from the approved plan
- **A seventh verdict, `present` (tier 4).** It covers a kernel file that is built, an installed OpenWrt project, and a BusyBox applet that is in the table. FirmSift has no call graph for these, so it doesn't call them `reachable`. Both are kept.
- **The baseline CSV stays pre-filter** (ADR 0006: it is the "before"). The filtered list is a separate file from `firmsift filter`, with `verdict`, `kept`, `tier`, `confidence`, `fix_source` and `why` columns.
- **Kernel `absent` means a missing file plus the CNA's own "unaffected"**, not "every vulnerable function is visible and missing". The CNA gives no function names.
- **The new readers are in `strscan.py`**, not `elfscan.py`, because the kernel image isn't ELF.
- **A disagreement in the export check is reported, not fatal.** The two kinds of disagreement differ:
  - Every "built in but not seen" file checked is a symbol exported under an `#ifdef` inside a built file. That errs on the safe side: such a file keeps its CVEs.
  - The one "not built but seen" file on 4.14 is `arch/frv/kernel/frv_ksyms.c`. MIPS exports the same names from code the index doesn't attribute to a single file.

  Both are listed in the report.
- **Kmods that aren't in the image but could be installed later** with opkg are counted as not shipped. FirmSift judges the image as shipped. A device whose owner installs `kmod-fs-f2fs` is a different image.

## Consequences
- **Two tiers never fire on the corpus.** No pair reached tier 3 (`unreachable`) or `unused` on either image.
  - **Tier 3.** Only one userland pair per image, musl's CVE-2025-26519, had every changed function located as a library export. None of them is imported by another file. But 8 files (19.07.10) and 2 files (24.10.8) import `dlsym`, so the pair stays `undecided`.
  - **`unused`.** 8 files on each image import `dlopen`, so `unused` can't fire at all: any of them may load a library by name.

  So binary analysis's open question, whether MIPS16e reachability can be trusted, has not been tested by any downgrade yet. Evaluation must look for cases where tier 3 does fire.
- **The hand-check found two unsafe `absent` verdicts**, and both were fixed before the numbers were taken (`FILTER_VERSION` 2):
  - **unlzma (CVE-2021-42374).** NVD's description says any applet that decompresses LZMA can trigger it, tar included.
  - **hush (CVE-2021-42376).** BusyBox can build hush as the `sh` applet.

  `absent` now needs every applet to be one whose code lives only in its own source file, and no name that could stand in for it (`sh`, `bash`) in the table. That leaves no BusyBox `absent` on either image.
- **Userland is mostly `undecided`.** Most userland fixes have no upstream diff link, or touch internal functions that a stripped binary doesn't name. That is the honest result of "only names FirmSift can see". Reference builds would change it, and are out of scope by decision.
- **Pair counts double-count kernel CVEs.** A kernel CVE usually matches both `linux` and `linux-backports`, so the report also counts unique CVEs. A CVE counts as downgraded only when all its pairs are.
- **No recall is claimed.** Whether a downgraded CVE was really not exploitable on the device needs fixed-later truth. That is evaluation.
- A `.h` change, an `outside any function` change, a Makefile an OpenWrt patch touches, and an unknown CONFIG all keep the CVE. The filter's reach grows only as these are modelled, never by relaxing them.
