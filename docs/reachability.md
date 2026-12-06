# The reachability filter: results and hand-check (Phase 5)

Decisions are in [ADR 0008](adr/0008-reachability-filter.md).

**Where the numbers come from.** `eval/filter_measure.py` wrote two reports, run on 2026-12-06 with `FILTER_VERSION` 2:
- `eval/reports/filter-openwrt-19.07.10-archer-c7-v2.json` (and `.csv`);
- `eval/reports/filter-openwrt-24.10.8-archer-c7-v2.json` (and `.csv`).

Every number below comes from one of them, unless a test is named.

**Inputs.**
- NVD snapshot `b369373970a317f5`, the same as the Phase 3 baselines.
- vulns.git at `22d2a6bbc921`.
- OpenWrt `v19.07.10` (`d03dc49943db`) and `v24.10.8` (`0b795ce79e23`).
- Linux 4.14.275 with backports 4.19.237, and Linux 6.6.144 with backports 6.12.96.

**What is not claimed.** No recall is claimed: whether a downgraded CVE truly couldn't affect the device is Phase 6's measurement, against fixed-later truth.

## What the filter decided

| | OpenWrt 19.07.10 | OpenWrt 24.10.8 |
|---|---|---|
| Version-matched pairs | 10,484 | 1,925 |
| Downgraded pairs | 6,723 (64.1%) | 1,150 (59.7%) |
| Unique CVEs | 5,586 | 1,395 |
| **Unique CVEs downgraded** (every pair of the CVE downgraded) | **2,539 (45.5%)** | **633 (45.4%)** |
| `not_built` (tier 1) | 6,417 | 1,104 |
| `absent` (tier 2) | 306 | 46 |
| `unused` / `unreachable` (tiers 1, 3) | 0 / 0 | 0 / 0 |
| `present` (tier 4) | 416 | 130 |
| `undecided` | 3,345 | 645 |
| Confidence of the downgrades | all `high` | all `high` |

**Why pair counts overstate the cut.** A kernel CVE usually matches both `linux` and `linux-backports`, because both carry NVD's `linux_kernel` CPE. The backports pair is `not_built` whenever the fix is outside the wireless stack. So the unique-CVE row is the one to quote.

### By component

| Component | 19.07.10 | 24.10.8 |
|---|---|---|
| `linux` | not_built 1,802 · absent 306 · present 358 · undecided 2,543 | not_built 449 · absent 46 · present 120 · undecided 619 |
| `linux-backports` | not_built 4,603 · present 44 · undecided 724 | not_built 647 · present 8 · undecided 12 |
| `u-boot` | not_built 9 · undecided 29 | not_built 7 · undecided 4 |
| `openwrt` | not_built 2 · present 6 · undecided 3 | not_built 1 · present 2 |
| `ppp` | not_built 1 | — |
| `busybox` | present 8 · undecided 8 | undecided 7 |
| other userland components | undecided 38 (dnsmasq 14, hostapd 7, wpa_supplicant 6, dropbear 3, gcc 3, lua 2, musl 2, json-c 1) | undecided 3 (gcc, mbedtls, musl) |

### Fix-data source of each pair

| Source | 19.07.10 | 24.10.8 |
|---|---|---|
| `kernel_files` (vulns.git) | 8,876 | 1,867 |
| `fix_diff` (upstream fix commit) | 30 | 12 |
| `description` (NVD text) | 25 | 4 |
| `none` | 1,553 | 42 |

`none` covers two kinds of pair:
- **Kernel and backports pairs** (1,504 on 19.07.10, 34 on 24.10.8): CVEs with no kernel CNA record naming files. The sampled ones (CVE-2019-3016, CVE-2021-20268, CVE-2023-5158) were assigned by other CNAs.
- **Userland pairs** (49 and 8): no upstream diff link and no function named in the description.

All of them stay `undecided`.

### Downgraded pairs by severity

| Severity | 19.07.10 downgraded / kept | 24.10.8 downgraded / kept |
|---|---|---|
| CRITICAL | 144 / 67 | 71 / 41 |
| HIGH | 2,161 / 1,128 | 439 / 278 |
| MEDIUM | 4,396 / 2,494 | 635 / 454 |
| LOW | 22 / 72 | 5 / 2 |

## Checking the rebuilt kernel configuration against the image

`validate_exports` takes every symbol exported from a single source file. It checks the model's build state for that file against the exported-symbol strings in the shipped kernel image: 5,681 names in 4.14.275 and 7,134 in 6.6.144. Files built as shipped modules are skipped, because their exports live in the `.ko`.

| | 19.07.10 (4.14.275) | 24.10.8 (6.6.144) |
|---|---|---|
| Model "built in", export seen | 490 | 571 |
| Model "built in", export **not** seen | 18 | 24 |
| Model "not built", export not seen | 1,931 | 2,178 |
| Model "not built", export **seen** | 1 | 0 |
| Agreement | 99.22% | 99.13% |

**"Not built but seen"** is the direction that would hide a CVE. It happened once:
- **The file.** `arch/frv/kernel/frv_ksyms.c` on 4.14. It is another architecture, so it is genuinely not built.
- **Why it looks seen.** Its export names (`__cmpxchg_32`, …) are also exported on MIPS, from code that isn't attributed to a single file in the index.

**"Built in but not seen"** is the safe direction. A file the model calls built in keeps its CVEs. Every case listed in the report is an export under an `#ifdef` inside a built file:
- `_save_msa` (MSA FPU);
- `__copy_*_eva` (EVA);
- `unwind_stack_by_address`.

The model works per file, not per line.

## Hand-check

Each verdict below was checked against the raw data, not against FirmSift's own reason:
- kernel config verdicts: the `CONFIG_` line in OpenWrt's config file at the tag, and whether any kmod sets the symbol;
- module verdicts: the `.ko` list in the image;
- `absent`: the CNA record;
- userland: the fix diff, the applet table and the installed packages.

Samples were picked by `eval/filter_measure.py` (a hash of the CVE id, three per component and verdict). A few were added to cover each reason.

### OpenWrt 19.07.10

| CVE | Component | Verdict | Checked | OK? |
|---|---|---|---|---|
| CVE-2026-23281 | linux | not_built | `drivers/net/wireless/marvell/libertas/main.c`. `# CONFIG_LIBERTAS is not set` and `# CONFIG_WLAN_VENDOR_MARVELL is not set` in `target/linux/generic/config-4.14`; no kmod sets them. | yes |
| CVE-2024-38582 | linux | not_built | `fs/nilfs2/segment.c`. `# CONFIG_NILFS2_FS is not set`; no kmod. | yes |
| CVE-2026-52962 | linux | not_built | `fs/ceph/xattr.c`. `# CONFIG_CEPH_FS is not set`; no kmod. | yes |
| CVE-2022-49326 | linux | not_built | `rtl818x/rtl8180/dev.c`. `# CONFIG_RTL8180 is not set`, `# CONFIG_WLAN_VENDOR_REALTEK is not set`. | yes |
| CVE-2023-52805 | linux | not_built | `fs/jfs/jfs_imap.c`. Built only as `jfs.ko`; no `jfs.ko` among the image's 66 `.ko` files. | yes |
| CVE-2024-50090 | linux | absent | `drivers/gpu/drm/xe/xe_bb.c` isn't in 4.14.275, and the CNA lists 4.14.275 as unaffected. | yes |
| CVE-2022-49598 | linux | present | `net/ipv4/tcp_output.c`, built in. | yes |
| CVE-2026-23279 | linux-backports | present | `net/mac80211/mesh.c`; `mac80211.ko` is in the image. | yes |
| CVE-2021-42384 | busybox | present | The description names the awk applet; awk is in the applet table. | yes |
| CVE-2021-42374 | busybox | was `absent`, now undecided | The description names unlzma, which is not in the table. But NVD's own text says any applet that decompresses LZMA can trigger it, tar included. **Unsafe; fixed** (ADR 0008). | fixed |
| CVE-2021-42376 | busybox | was `absent`, now undecided | The description names hush, which is not in the table. But BusyBox can build hush as `sh`, and `sh` is in the table. **Unsafe; fixed.** | fixed |
| CVE-2024-57256 | u-boot | not_built | The fix changes `fs/ext4/ext4_common.c` (bootloader); the image ships only `fw_printenv`. | yes |
| CVE-2022-4603 | ppp | not_built | The fix changes only `pppdump/`; the image ships `pppd` and `rp-pppoe.so`. | yes |
| CVE-2025-62525 | openwrt | not_built | The fix is in OpenWrt's `ltq-ptm` (Lantiq DSL), which isn't installed on ath79. | yes |
| CVE-2025-26519 | musl | undecided | The changed functions are exports nobody imports, but `uclient-fetch`, `fw3` and `rpcd` import `dlsym`. | yes |

### OpenWrt 24.10.8

| CVE | Component | Verdict | Checked | OK? |
|---|---|---|---|---|
| CVE-2026-68152 | linux | not_built | `drivers/net/amt.c`. `# CONFIG_AMT is not set` in `target/linux/generic/config-6.6`; no kmod. | yes |
| CVE-2026-53107 | linux | not_built | `libertas/if_usb.c`. `# CONFIG_LIBERTAS is not set`, `# CONFIG_LIBERTAS_USB is not set`. | yes |
| CVE-2026-68176 | linux | not_built | `kernel/trace/trace_mmiotrace.c`. `# CONFIG_MMIOTRACE is not set`, `# CONFIG_FUNCTION_TRACER is not set`. | yes |
| CVE-2026-64436 | linux | not_built | `net/key/af_key.c`. Built only as `af_key.ko`; not among the image's 73 `.ko` files. | yes |
| CVE-2026-64323 | linux | not_built | `fs/udf/super.c`. Built only as `udf.ko`; not in the image. | yes |
| CVE-2026-31582 | linux | absent | `drivers/hwmon/powerz.c` isn't in 6.6.144, and the CNA lists 6.6.144 as unaffected. | yes |
| CVE-2026-68138 | linux | present | `net/sched/sch_api.c`, built in. | yes |
| CVE-2026-23118 | linux | undecided | 7 files: 1 absent, 5 not built, 1 unknown. One file decides nothing, so the CVE is kept. | yes |
| CVE-2026-23152 | linux-backports | present | `net/mac80211/mlme.c`; `mac80211.ko` is in the image. | yes |
| CVE-2024-57257 | u-boot | not_built | The fix changes `fs/squashfs/sqfs.c` (bootloader); only `fw_printenv` ships. | yes |
| CVE-2026-62947 | openwrt | present | The fix is in `cgi-io`, which is installed. | yes |

Result: 24 of 26 verdicts were right as first produced. The 2 wrong ones were BusyBox `absent` verdicts drawn from the description. Both would have hidden a CVE, and both were fixed before the numbers above were taken. Regression test: `test_busybox_applets`.

## What the filter doesn't reach yet
- **Userland is mostly undecided.** On 19.07.10, 78 of 104 userland pairs are undecided; on 24.10.8, 14 of 24. The causes:
  - **No fix data** (49 and 8 pairs): no upstream diff link and no function named in the description.
  - **Unnamed changed functions** (11 and 1 pairs): the fix changes functions a stripped binary doesn't name.
  - **Description-named functions FirmSift can't locate by name** (17 and 4 pairs).
  - **Behind `dlsym` users** (1 pair each).
- **Tiers 1 (`unused`) and 3 (`unreachable`) never fired.**
  - **`unused`.** 8 files on each image import `dlopen`, so no library can be called unused.
  - **`unreachable`.** The only located library functions (musl's CVE-2025-26519) are behind `dlsym` users.

  MIPS16e reachability (ADR 0007) therefore isn't yet tested by any downgrade.
- **Kernel `undecided`** (2,543 and 619 `linux` pairs) comes from three things:
  - CONFIG symbols the published config doesn't set;
  - headers;
  - CVEs from before the kernel CNA, which has no file list for them.
