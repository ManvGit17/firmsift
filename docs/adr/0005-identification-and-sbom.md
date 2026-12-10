# ADR 0005: Component identification and the CycloneDX SBOM

- Status: accepted
- Date: 2026-12-05
- Code: `firmsift/identify/`, `firmsift/store/migrations/002_components.sql`, `eval/sbom_check.py`

## Context
Intake left a job with an extracted tree in a Docker volume and a file inventory (`job_files`). Identification turns that into a list of **upstream components with versions, CPEs and PURLs**, records how sure FirmSift is of each one, and writes a valid CycloneDX SBOM. CVE matching matches CVEs on these CPEs, and the reachability filter needs to know which files belong to which component. So identification has to be right, and wherever it is uncertain, the SBOM has to say so.

the prior-art review showed where off-the-shelf tools go wrong on OpenWrt:
- Syft typed every opkg package as `deb`.
- It kept OpenWrt's package release in versions (`dnsmasq 2.80-16.3`).
- It produced CPEs that NVD doesn't use (Dropbear, and `libc` instead of musl).

Facts checked before deciding (2026-12-05, read-only sandboxed probes of both corpus images):
- **OpenWrt 19.07.10:** `usr/lib/opkg/status` lists 113 installed packages. Each `usr/lib/opkg/info/<pkg>.control` gives `Version`, `Source`, `SourceName` and `License`, with **no `CPE-ID`**. `<pkg>.list` gives the package's files.
- **OpenWrt 24.10.8:** 150 packages. Many control files carry **`CPE-ID: cpe:/a:vendor:product`** (CPE 2.2).
- **Version banners in binaries:** `BusyBox v1.30.1`, and `hostapd v2.9` / `wpa_supplicant v2.9` inside `usr/sbin/wpad`, even though that package's version is the git snapshot `2019-08-08-ca8c2bd2-8`. Also `Lua 5.1.5`. The banner `Linux version 4.14.275` is in the LZMA kernel *outside* the root filesystem.
- **No banner** for dnsmasq, Dropbear or musl. For these the package database is the only version source.
- **CPE products:** each catalog vendor:product was checked against the NVD CPE API. The results are in `docs/identify/nvd-cpe-check-2026-12-05.tsv`. OpenWrt's own projects (ubus, uci, procd, uhttpd …) have no NVD product; their CVEs are filed under `o:openwrt:openwrt`. `netfilter:nftables` does not exist in NVD.
- **PURLs:** the purl-spec type registry has no `opkg` or `openwrt` type.
- **CycloneDX library:** cyclonedx-python-lib 11.14.0 supports 1.6 fully, and 1.7 only in its basics.

## Decisions

| Decision | Reason |
|---|---|
| **Two halves.** `firmsift/identify/scan.py` (stdlib only, `python3 -I`) runs in the pinned unblob image under the same `docker_run_argv` as the walker: `--network none`, no capabilities, read-only root, volume mounted read-only, 1 GB, 1 CPU, 32 PIDs, 300 s. It prints JSON **evidence** only. The host validates that JSON with Pydantic (`IdentifyOutput`, `extra="forbid"`), then maps components, parses versions, assigns confidence and builds CycloneDX. | Firmware bytes are never parsed outside the sandbox (ADR 0004). The host can't read Docker Desktop volumes anyway. |
| **What the scanner reads** (lstat, `O_NOFOLLOW`, bounded reads): os-release, openwrt_release, the opkg status, control and list files, the dpkg status, whether an apk DB is present, `lib/modules/<ver>`, and **signature hits**. Signatures are anchored, bounded regexes for 13 version banners. They run on ELF files inside a root filesystem and on files ≥ 64 KiB outside one (kernel images). Limits: 64 MiB per file, 1 GiB in total, 2048 characters per field, package names checked against a regex before any path join. | These are the sources the probes showed exist. The tree is attacker-controlled, so every read is capped and no link is followed. |
| **A component is an upstream project, grouped by OpenWrt source package.** For example, `iptables`, `ip6tables`, `libip4tc2`, `libip6tc2` and `libxtables12` become one `iptables 1.8.3`. `wpad-basic` becomes both `hostapd` and `wpa_supplicant`. The binary packages and their files stay on the component (`firmsift:package` properties, `evidence.occurrences`). | CVEs are filed against upstream projects. The reachability filter needs component → files. |
| **A reviewed catalog** (`firmsift/identify/catalog.toml`) maps each source package to an upstream name, CPE, version rule and corroborating signatures. Special cases: the toolchain `libc`/`libpthread` → **musl**, confirmed by the ELF interpreter in `job_files`; `libgcc` → gcc; `kernel` and `kmod-*` → `linux_kernel`; mac80211 → `linux-backports` at the backport version. | Every Syft error in the prior-art review was a mapping error. A reviewed table beats guessing a vendor from a package name. |
| **CPE provenance.** A control-file `CPE-ID` (2.2) is converted to 2.3. It **wins** when it agrees with the catalog product or one of its NVD aliases. Otherwise the catalog CPE is kept and the control value is recorded in `firmsift:control-cpe`; for example, `wpad`'s CPE-ID says hostapd, but wpa_supplicant is a separate NVD product. A package that the catalog doesn't know but that carries a CPE-ID uses that CPE-ID. Every component says where its CPE came from: `cpe_source` = `control`, `catalog` or `none`. | The firmware's own metadata is the best evidence when it exists, but one source package can ship two NVD products. |
| **Unmapped packages stay in the SBOM**, with a PURL and no CPE, and are counted (`unmapped`). | Nothing is hidden. "Unmapped" means "can't be CVE-matched yet", and the count makes that gap visible. |
| **An OS component** `o:openwrt:openwrt:<VERSION_ID>` is built from os-release and also used as the SBOM's metadata version. | Many OpenWrt CVEs (uhttpd, ubus, opkg) are filed only against `openwrt:openwrt`. |
| **Versions** (`versions.py`): the trailing OpenWrt package release (`-16.3`, `-r3`) is stripped. Kernel and kmod versions are split (`4.14.275+4.19.237-1-1` gives kernel 4.14.275 and backports 4.19.237). A **git snapshot** (`2019-08-08-ca8c2bd2`, `2024.09.15~5ace39b0`, `git-22.099…`) gets **no upstream version from the package DB**. Its date and commit are kept as properties. If a banner exists, the component takes the banner's version at lower confidence. | A snapshot taken after 2.9 may already contain later fixes, so calling it "2.9" from the DB alone would be false certainty. |
| **Confidence** is written to CycloneDX 1.6's native `evidence.identity` (field `version`, overall `confidence`, one `method` per piece of evidence). The scale is below. | The plan asks for per-component confidence. The standard field keeps it machine-readable for CVE matching/5 and for other tools. |
| **CycloneDX 1.6 JSON**, built with cyclonedx-python-lib and checked with its strict JSON-schema validator before it is stored. An invalid document fails the job (`sbom_invalid`). PURLs are `pkg:generic/<name>@<ver>?distro=openwrt-<release>`. The serial number is a UUIDv5 of the image hash, the FirmSift version and the component refs, so a re-run gives the same serial. | Grype, Trivy and Dependency-Track all read 1.6. There is no registered opkg purl type, so `generic` is the honest choice. |
| **Pipeline:** a new job state `identifying` follows `walking`. Files, components and the SBOM are stored in one transaction. A failed scan fails the job with `identify_error`, `identify_timeout` or `identify_oom`. **Zero components is not a failure**: the result is an empty SBOM plus a coverage warning. `firmsift identify <job>` re-runs only this stage on a kept volume. `firmsift sbom <image>` reuses the latest succeeded job for the same SHA-256 when its volume still exists. | Same failure model as intake. Improving the catalog doesn't require unpacking again. |

### Confidence scale

| Evidence | Confidence | Example (19.07.10) |
|---|---|---|
| Package DB release version **and** a banner that agrees | 1.0 | BusyBox 1.30.1, the kernel |
| Package DB release version, no banner | 0.9 | dnsmasq 2.80, Dropbear 2019.78 |
| Package DB and banner **disagree** (`firmsift:version-conflict`) | 0.6 | none |
| Banner only, no package | 0.6 | none |
| Snapshot, version taken from a banner; or an `x.y.git-…` base version | 0.5 | hostapd 2.9, ppp 2.4.7 |
| Snapshot with no banner: **no version**, CPE version `*` | 0.3 | ubus, uci, LuCI |

Summary bands: high ≥ 0.9, medium ≥ 0.5, low below that.

## Results (from scripts in this repo)

| Image | Components | With a CPE | CPE from control / catalog | Unmapped |
|---|---|---|---|---|
| OpenWrt 19.07.10, Archer C7 v2 | 47 | 17 | 0 / 17 | 30 |
| OpenWrt 24.10.8, Archer C7 v2 | 57 | 19 | 12 / 7 | 38 |

Source: `make sbom IMAGE=<image>` on 2026-12-05. On the 10 hand-checked components of 19.07.10 (`eval/groundtruth/`), `eval/sbom_check.py` scores FirmSift **10/10** and Syft v1.57.2's the prior-art review SBOM **1/10**. Details are in [docs/sbom-handcheck.md](../sbom-handcheck.md). `tests/test_pipeline.py` asserts the 10 values end to end and checks that a re-identify run gives an identical component list.

Pinned Grype v0.122.1 reads both SBOMs offline (`--network none`, local DB). This is only a check that another tool can consume the files, not a CVE result.

## Limitations and residual risks

| Limitation | Effect | Follow-up |
|---|---|---|
| **An unknown version becomes CPE version `*`.** | Grype reads `*` as "any version" and reports every CVE for the product. LuCI showed this. | CVE matching must treat `*` as "needs review", never as "affected". |
| **apk databases** (OpenWrt 25.x and later, Alpine) are detected but not parsed. | They are reported as a coverage gap (`coverage_gaps`), not silently missed. | Parse `lib/apk/db/installed` when the corpus gets a 25.x image. |
| **OpenWrt's own projects** (ubus, uci, procd, uhttpd …) have no NVD product. | They show up as unmapped, and the OS CPE covers them. | CVE matching matches `o:openwrt:openwrt` CVEs and records the sub-project from the CVE text where possible. |
| **Backports map to `linux_kernel`** at the backport version. | They may match kernel CVEs that the backported drivers do not contain. | The reachability filter decides. |
| **uboot-envtools maps to `denx:u-boot`**, and libgcc maps to gcc. | Most U-Boot and GCC CVEs are in the bootloader or the compiler, not in these runtime pieces. Both carry a `firmsift:note`. | CVE matching can down-rank by note, and the reachability filter decides. |
| **No package dependency graph.** | The SBOM's dependency graph is flat (image → every component). | Add the opkg `Depends:` edges if a consumer needs them. |
| **Banners can be faked or stale** (a vendor edits a string). | A banner never raises confidence above what agreement with the package DB gives, and a disagreement is flagged, never resolved silently. | none |
