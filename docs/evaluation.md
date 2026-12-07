# Evaluation: results and hand-check (Phase 6)

Method, truth definitions and deviations: [ADR 0009](adr/0009-evaluation.md). The numbers are in [eval/reports/report.md](../eval/reports/report.md), which `make eval` regenerates; this page quotes it and adds what a script can't, the hand-check.

**Where the numbers come from.**
- `eval/run.py` writes `eval/reports/eval/<image>.json` and `truth-<image>.csv`;
- `eval/report.py` renders `report.md` from them;
- `eval/handcheck.py` prints the sample and the ath10k bound used below, from the same files;
- `eval/userland_parts.py` writes the userland part rows of the truth.

## Headline

From report.md: on six OpenWrt releases of one device, the filter kept **2,049 of 2,049** vulnerabilities whose code shipped and a later release fixed (Wilson 95% [99.8%, 100.0%]). It removed **66.1%** of the false positives (9,486 of 14,351). Findings per image fell from 3,711 to 1,993 on average (46.3% fewer).

What the 100% means, and what it doesn't:
- **It is recall on the decidable part.** Truth labels about 74% of the unique CVEs: positives plus negatives, out of everything version-matched. The rest are "unknown" (headers only, no CNA file list, a directory Makefile the tree index doesn't hold, umbrella components) or "shipped-other" (shipped, not shown fixed later). report.md gives every bucket per image. A downgrade inside "unknown" is neither credited nor penalised.
- **The filter never downgrades on a guess**, which is why it is high. Downgrades are `not_built` and `absent` on kernel files and named userland parts. A shipped file always keeps its CVE (all-or-nothing, ADR 0008). The cost shows on the other side: 4,865 negatives (34%) are still reported, mostly `undecided` (a header, an OpenWrt option FirmSift treats as unknown, or a Makefile it can't evaluate).
- **19.07.10's truth is weaker.** It is config truth: the SDK's real `.config` through FirmSift's own Kbuild evaluator, so it is not independent of the filter. Its 458 positives are included in the totals. Without them, recall on DWARF truth alone is 1,591/1,591.

## Did any downgraded CVE turn out to be real?

No, against the final truth. Getting there took two corrections **to the truth**, both found because the checks flagged them. They are recorded here because they show how a truth rule can be wrong:

1. **Unity builds.** The export check ("files truth calls not built, whose exports the kernel image still has") listed `kernel/sched/clock.c`, `completion.c`, `wait.c` and others on 24.10.8 and 25.12.6. Since Linux 5.18, `kernel/sched/build_utility.c` `#include`s those files, so they never appear as compile units of their own. The first DWARF rule called them "not shipped". Now a `.c` file with no unit, which no Kbuild object list names, is **unknown**. A file that is an unconditional part of a composite object (`xz_dec-y := xz_dec_syms.o …`) ships where its compiled sibling does.
2. **Conditional composite parts.** Rule 1's first version treated every part of a composite as linked whole. That produced six "misses" on 23.05.6 and 24.10.8: CVE-2026-23393, CVE-2026-31420 and CVE-2026-64537, all in `net/bridge/br_cfm.c` or `br_mrp_netlink.c`. Those files are parts of `bridge.o` only under `bridge-$(CONFIG_BRIDGE_CFM)` and `$(CONFIG_BRIDGE_MRP)`. OpenWrt's own `target/linux/generic/config-5.15` and `config-6.6` say `# CONFIG_BRIDGE_CFM is not set` and `# CONFIG_BRIDGE_MRP is not set`, and the debug vmlinux has no unit for either file. The filter's `not_built` was right, and the truth rule was wrong. CONFIG-conditional parts with no unit are now "not shipped".

Both corrections only ever move a label to "unknown", or to "shipped" for an unconditional part of a compiled object. Neither looks at the filter's verdict. Each has a unit test (`tests/test_eval_truth.py`).

**A shared blind spot: forked drivers.** The Archer C7 images ship `ath10k-ct`, an out-of-tree fork of the kernel's ath10k, built outside the kernel tree. A CVE in `drivers/net/wireless/ath/ath10k/*.c` is "not shipped" by both truth and filter, because the kernel's own ath10k isn't built, yet the fork may carry the same bug. `eval/handcheck.py` finds 7 such negatives, 5 of them downgraded (CVE-2022-49519 on 21.02.7; CVE-2024-56599 on 21.02.7, 22.03.7, 23.05.6 and 24.10.8). If all five were real, recall would be 2,049/2,054 (99.76%). Fixing this needs the fork's source in the reference data. It is listed as future work, not tuned here.

## Hand-check of the userland part rows

`eval/groundtruth/userland-parts.csv` has 61 rows, one per downgraded userland pair on the seven images. Every one was read against the job's file inventory:

| Kind | Rows | Check |
|---|---|---|
| U-Boot, fix only in `u-boot.bin` code (`fs/squashfs`, `fs/ext4`, `net/nfs*`, `cmd/i2c.c`, `boot/image-fit-sig.c`) | 43 | A sysupgrade image carries kernel + rootfs; the bootloader lives in its own flash partition. The images ship only `fw_printenv`/`fw_setenv` (U-Boot's `tools/env`), which compile none of these files. |
| ppp CVE-2022-4603, fix only in `pppdump/pppdump.c` | 5 | Only `usr/sbin/pppd` and the PPPoE plugin are installed; no `pppdump` on any image. |
| OpenWrt packages `ltq-ptm` (Lantiq DSL), `ead`, `cgi-io` | 13 | No `opkg`/`apk` database entry and no file of that name. `ltq-ptm` is Lantiq-only, and these are ath79 and bcm2709 images. IoTGoat ships LuCI without `cgi-io`. |

All 61 are `not_shipped`. None was found shipped.

## Sample of agreeing verdicts

`eval/handcheck.py` picks one CVE per (filter verdict, truth label, truth source) class: the one with the lowest SHA-256 of image label plus CVE id, so the pick is fixed in advance and not cherry-picked. Each was read against its evidence. Selected rows:

| Filter | Truth | Image, CVE | Checked |
|---|---|---|---|
| `not_built` | negative (DWARF) | 22.03.7, CVE-2026-63882 | The fix is in `drivers/gpu/drm/amd/amdkfd/kfd_svm.c`; it matched only `linux-backports`, and that file is not in OpenWrt's backports tree. |
| `not_built` | negative (config) | 19.07.10, CVE-2026-43244 | `net/kcm/kcmsock.c`; the SDK `.config` has `CONFIG_AF_KCM` off (`n`). |
| `absent` | negative (config) | 19.07.10, CVE-2021-47210 | `drivers/usb/typec/tipd/core.c` doesn't exist in 4.14.275, and the CNA lists 5.4.238 unaffected. |
| `present` | positive (DWARF) | 23.05.6, CVE-2026-63994 | `net/ipv4/ip_tunnel_core.c` is a compile unit of vmlinux; the CNA marks 6.6.144 (24.10.8) unaffected. Correctly kept. |
| `undecided` | positive (DWARF) | 22.03.7, CVE-2021-47582 | `drivers/usb/core/devio.c` is in `usbcore.ko`, which is in the image. Kept. |
| `undecided` | negative (DWARF) | 24.10.8, CVE-2026-64189 | `ip_set_core.c` is only in `ip_set.ko`, which the image doesn't ship. The filter keeps it because it can't decide; that is a false positive the filter leaves in. |
| `present` | negative (DWARF) | 21.02.7, CVE-2024-49888 | `kernel/bpf/verifier.c` is built, but the CNA says 5.4.238 was never affected: a version false positive that no build-based filter can remove. |

## Baselines, read critically

- **Syft → Grype** reports 51 CVEs over six images. Syft catalogs almost nothing in an opkg root filesystem; on 19.07.10 every match is BusyBox. Its recall is 31/2,049. Its "100% FPs removed" only reflects that it reports almost nothing. It also fails six of seven IoTGoat checks (report.md).
- **EMBA-style, verified only** has the best precision (67%) but finds 107 of 2,049 real vulnerabilities. Most NVD kernel descriptions name no source file. **EMBA's negatives** removes only 39 false positives and misses 14 real ones: paths named in a description that aren't in the tree, though the fix touched files that are.
- **IoTGoat P4 (pppd)** fails for the filter, and that is correct. FirmSift's only ppp CVE is the `pppdump` one, and IoTGoat doesn't ship `pppdump`. The wiki names pppd as outdated but gives no CVE. The check "at least one kept CVE" can't tell this apart from a miss, so it is reported as a fail and explained here.

## The `unused` and `unreachable` tiers

They still never fire. Every image has files importing `dlopen` (and `dlsym`), so the guards stop both tiers (report.md). With the guards removed (eval-only ablation), they would fire on musl CVE-2025-26519 (`iconv`) on all six OpenWrt images, and on mbedtls CVE-2021-44732 on IoTGoat. Truth labels both "shipped" (the libraries ship), and neither is a positive. Whether `iconv` is reachable through `dlsym` can't be decided from names alone. **MIPS16e reachability is still not tested by any downgrade.** The corpus has no case where the guard doesn't apply.

## Deviations found while running

See ADR 0009 for the code changes:
- apk support for OpenWrt 25.12;
- OpenWrt derivatives such as IoTGoat;
- the 25.12 kernel-hash location;
- 18.06's http mirror;
- nested backports roots and `scripts/module-common.c` in DWARF;
- running Grype as its own non-root user, so it can read the database volume Grype itself created.

`make refdata` lost three manifest records when two runs overlapped on day one. They were re-fetched, and the re-built indexes are byte-identical.
