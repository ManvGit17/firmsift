# SBOM hand-check: OpenWrt 19.07.10, TP-Link Archer C7 v2

The identification "done when" says the SBOM for a known image lists its main components with versions, hand-checked against 10 components.

- **Image:** `openwrt-19.07.10-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin`, SHA-256 `2631b76f…2460`. Its source is in `eval/corpus/images.csv`.
- **Truth file:** `eval/groundtruth/sbom-openwrt-19.07.10-archer-c7-v2.csv`.

Each row was checked by hand against what the image itself contains, using sandboxed, read-only probes of the extracted tree. Each expected CPE product was checked against the NVD CPE API (`docs/identify/nvd-cpe-check-2026-12-05.tsv`).

| # | Component | Version | CPE (part:vendor:product) | Evidence in the image |
|---|---|---|---|---|
| 1 | OpenWrt | 19.07.10 | `o:openwrt:openwrt` | `usr/lib/os-release` `VERSION_ID=19.07.10`; `etc/openwrt_release` |
| 2 | Linux kernel | 4.14.275 | `o:linux:linux_kernel` | opkg `kernel 4.14.275-1-<hash>`, `lib/modules/4.14.275`, and `Linux version 4.14.275` in the LZMA kernel (three sources agree) |
| 3 | BusyBox | 1.30.1 | `a:busybox:busybox` | opkg `busybox 1.30.1-6`, and `BusyBox v1.30.1` in `bin/busybox` |
| 4 | dnsmasq | 2.80 | `a:thekelleys:dnsmasq` | opkg `dnsmasq 2.80-16.3` (`-16.3` is OpenWrt's package release) |
| 5 | Dropbear | 2019.78 | `a:dropbear_ssh_project:dropbear_ssh` | opkg `dropbear 2019.78-2` |
| 6 | musl | 1.1.24 | `a:musl-libc:musl` | opkg `libc`/`libpthread 1.1.24-2` from `package/libs/toolchain`; ELF interpreter `/lib/ld-musl-mips-sf.so.1` |
| 7 | hostapd | 2.9 | `a:w1.fi:hostapd` | opkg `wpad-basic 2019-08-08-ca8c2bd2-8` is a git snapshot; `hostapd v2.9` in `usr/sbin/wpad` |
| 8 | wpa_supplicant | 2.9 | `a:w1.fi:wpa_supplicant` | the same package; `wpa_supplicant v2.9` in `usr/sbin/wpad` |
| 9 | iptables | 1.8.3 | `a:netfilter:iptables` | opkg `iptables`, `ip6tables`, `libip4tc2`, `libip6tc2`, `libxtables12` all `1.8.3-1` |
| 10 | Lua | 5.1.5 | `a:lua:lua` | opkg `lua`, `liblua 5.1.5-3`; `Lua 5.1.5` in `usr/bin/lua` and in the library |

hostapd and wpa_supplicant come from a git snapshot. FirmSift reports their versions from the banner at confidence 0.5 and keeps the snapshot date and commit as properties (ADR 0005). The banner version is the hand-checked truth because it is what the binary says. Whether the snapshot carries fixes made after 2.9 is a CVE matching/5 question.

## Scores

Reproduce:

```sh
make sbom IMAGE=openwrt-19.07.10-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin
uv run python eval/sbom_check.py ~/firmsift-data/sboms/2631b76f02d610607f9f37b4d005640280234c9f9bfea510c214da8d82cb2460.cdx.json
uv run python eval/sbom_check.py ~/firmsift-data/prior-art/syft.cdx.json   # Syft's SBOM from the prior-art review run
```

A row counts as **correct** only when some CPE in the SBOM has the expected part:vendor:product **and** the expected version. For Syft, the extra `syft:cpe23` CPEs in its properties are also counted, so Syft is not penalised for where it puts them.

| Component | FirmSift | Syft v1.57.2 |
|---|---|---|
| openwrt 19.07.10 | correct | missing |
| linux 4.14.275 | correct | missing |
| busybox 1.30.1 | correct | correct |
| dnsmasq 2.80 | correct | wrong version (`2.80-16.3`) |
| dropbear 2019.78 | correct | missing |
| musl 1.1.24 | correct | missing |
| hostapd 2.9 | correct | missing |
| wpa_supplicant 2.9 | correct | missing |
| iptables 1.8.3 | correct | missing |
| lua 5.1.5 | correct | wrong version (`5.1.5-3`) |
| **correct** | **10/10** | **1/10** |

Run on 2026-12-05 at the identification commit.

This is one image and 10 components that were picked as the main ones. It shows that the mapping works. It is not a recall measurement over a corpus; that is evaluation.
