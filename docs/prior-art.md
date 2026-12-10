# Prior art: what exists, where it stops, what FirmSift adds

the prior-art review, 2026-12-05.

- **Run hands-on:** unblob, Syft, Grype, Trivy, cve-bin-tool.
- **Covered from source, not run:** EMBA. Its installer on WSL adds a second Docker Engine and needs 18+ GB, and its WSL support is labelled experimental. The decision is in [ADR 0001](adr/0001-environment-and-tooling.md).
- **Covered from docs only:** FACT, as the plan allows.

## 1. Test image

| Field | Value |
|---|---|
| Image | `openwrt-19.07.10-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin` |
| Source | https://downloads.openwrt.org/releases/19.07.10/targets/ath79/generic/ |
| SHA-256 | `2631b76f02d610607f9f37b4d005640280234c9f9bfea510c214da8d82cb2460` (matches OpenWrt's `sha256sums`) |
| Size | 4,456,747 bytes |
| Why this image | Old (2022) GPL release, small, MIPS 24Kc. Many CVEs are known to have been fixed after it. |

## 2. How the tools were run

- Every tool ran in a pinned container on Docker Desktop 29.5.3, one at a time.
- Every scan of firmware content used `--network none`, `--cap-drop ALL` and `--security-opt no-new-privileges`, with a memory limit.
- Inputs were mounted read-only from Docker named volumes.
- Only the vulnerability-database downloads had network access, and they ran in separate containers.
- Time is wall-clock. Peak memory is the cgroup's `memory.peak`.
- Raw outputs are kept outside the repo in `~/firmsift-data/prior-art/`. The small text outputs are committed in [`prior-art/`](prior-art/).

```sh
# unblob (sandboxed)
docker run --rm --network none --memory 2g --memory-swap 2g --cpus 4 --pids-limit 512 \
  --cap-drop ALL --security-opt no-new-privileges \
  -v firmsift-images:/data/input:ro -v firmsift-prior-unblob:/data/output \
  ghcr.io/onekey-sec/unblob:26.11.26 --report /data/output/report.json -e /data/output/extract /data/input/<image>

# Syft -> CycloneDX SBOM of the extracted squashfs root
docker run --rm --network none --memory 2g --cap-drop ALL --security-opt no-new-privileges \
  -e SYFT_CHECK_FOR_APP_UPDATE=false -v firmsift-prior-unblob:/o:ro -v firmsift-prior-out:/out \
  anchore/syft:v1.57.2-debug /syft scan dir:<rootfs> -o cyclonedx-json=/out/syft.cdx.json -o syft-table=/out/syft.txt

# Grype on the SBOM (DB fetched beforehand in a separate container; scan offline)
docker run --rm --network none --memory 2g ... -e GRYPE_DB_AUTO_UPDATE=false \
  anchore/grype:v0.122.1-debug /grype sbom:/out/syft.cdx.json -o json=/out/grype.json

# Trivy, both on the rootfs and on the Syft SBOM (offline, DB pre-fetched)
docker run --rm --network none ... aquasec/trivy:0.77.0 rootfs --offline-scan --skip-db-update --scanners vuln,secret <rootfs>
docker run --rm --network none ... aquasec/trivy:0.77.0 sbom --offline-scan --skip-db-update /out/syft.cdx.json

# cve-bin-tool 3.4 (pip-installed into python:3.12-slim; data update separate; scan offline)
cve-bin-tool -u never --offline -d OSV,EPSS,GAD -f json -o /out/cbt.json <rootfs>
```

## 3. Hands-on results

| Tool (version) | What it produced on the test image | Time | Peak RAM | Data on disk |
|---|---|---|---|---|
| **unblob** 26.11.26 | Extracted squashfs v4 root, LZMA kernel and cpio initramfs: 864 regular files, 143 ELF, 190 symlinks, 0 setuid, 5 unknown chunks. opkg status lists 113 packages | 11 s | 585 MB | 25 MB output |
| **Syft** 1.57.2 | 114 package rows. All 113 opkg packages were typed **`deb`** and listed twice. 1 binary-classified package (`busybox 1.30.1`, the only `pkg:generic` PURL). 227 CPEs generated, many wrong (below) | 2 s | 149 MB | — |
| **Grype** 0.122.1 | **17 CVEs, all on BusyBox 1.30.1**, all by CPE match: 1 Critical, 11 High, 3 Medium, 2 Low. Nothing for dnsmasq, Dropbear, the 4.14.275 kernel, musl, uhttpd or hostapd | 11 s | 1.85 GB | DB 3.5 GB |
| **Trivy** 0.77.0, rootfs | **0 findings.** No OS detected, no language packages | <1 s | 43 MB | DB 1.8 GB |
| **Trivy** 0.77.0, on Syft SBOM | **0 findings.** `Detected OS family="openwrt" version="19.07.10"`, then `Unsupported os` | <1 s | 30 MB | — |
| **cve-bin-tool** 3.4 | **0 products with known CVEs.** It could not obtain NVD data (below), so its DB held only Red Hat's 28,314 entries | 14–16 s | 142 MB | 1.7 GB |

For comparison, querying NVD directly with correct CPEs (done during the environment check) returned:

| Component | NVD CVEs |
|---|---|
| BusyBox 1.30.1 | 16 |
| dnsmasq 2.80 | 14 |
| OpenSSL 1.1.1d | 56 |
| Dropbear 2019.78 | 3 |
| mbedTLS 2.16.3 | 37 |

OpenSSL and mbedTLS are not on this image; they were sample queries.

### Why the counts are so low: identification, not matching

Syft's CPEs for OpenWrt packages:

| Syft output | Problem | What NVD needs |
|---|---|---|
| `cpe:2.3:a:thekelleys:dnsmasq:2.80-16.3` | OpenWrt release suffix kept in the version | version `2.80` |
| `cpe:2.3:a:dropbear:dropbear:2019.78-2` | wrong vendor/product | `dropbear_ssh_project:dropbear_ssh:2019.78` |
| `cpe:2.3:a:libc:libc:1.1.24-2` | OpenWrt's `libc` package is **musl** | `musl-libc:musl:1.1.24` |
| `cpe:2.3:a:uhttpd:uhttpd:2020-10-01-3abcc891-1` | git-snapshot version, no NVD product | needs a commit-based check |

Trivy refuses OpenWrt as an OS. cve-bin-tool 3.4 couldn't get NVD data at all:
- Its `json-mirror` source (`mirror.cveb.in/nvd/json/cve/1.1`) is empty; the 2024 feed returns 404.
- Its `json-nvd` mode still uses NVD's retired 1.1 feeds.
- Its OSV source needs `gsutil`.
- Its GitLab advisory source crashes on a YAML document.

None of these failures produced an error exit, which makes them easy to miss.

**Implication for FirmSift.** On real OpenWrt firmware, the off-the-shelf pipeline under-reports (false negatives). The "hundreds of matches" noise only appears once components are identified correctly. Examples:
- The 4.14.275 kernel alone would draw a large number of version-range matches.
- Some matches are on the wrong product. Grype's BusyBox list includes CVEs for applets that may not be compiled in.

So correct identification comes first. The reachability filter is measured against a correctly identified noisy baseline, not against Grype's under-report.

## 4. Tools covered from source and docs

### EMBA v2.0.5 (`v2.0.5-ice-edt`, source read at that tag)
EMBA is the closest firmware-specific tool. Two modules do verification similar to FirmSift's tiers:

- **S26 `kernel_vuln_verifier`** follows Fraunhofer FKIE's method ([arXiv 2209.05217](https://arxiv.org/abs/2209.05217)).
  - It extracts kernel source file paths from each CVE's **description text**.
  - It marks the CVE **verified** if either:
    - a symbol the firmware kernel exports appears in that source file, or
    - the file is compiled under the firmware's kernel config (a dry-run `make` of the matching kernel source).
  - It skips CVEs whose path is under another architecture's `arch/`.
- **S118 `busybox_verifier`**: a BusyBox CVE is **verified** if the name of an applet compiled into the image appears in the CVE description.

**Where they stop:**
- They cover the kernel and BusyBox only.
- The link between a CVE and code is a text heuristic on the description, not the fix commit.
- They tag CVEs as verified and drop none, so there is no published noise reduction.
- No userspace call graph, so no reachability.
- EMBA's `quick-scan` profile disables both modules.

Other relevant EMBA pieces:
- F17 wraps cve-bin-tool, so it inherits that tool's data limits.
- S13/S14 rank "weak function" use (e.g. `strcpy`), which is not CVE-specific.

### FACT (docs only)
A firmware analysis framework (FKIE) with a plugin system: unpacking, software identification, CVE lookup, known-vulnerability signatures. It is a web platform for analysts, not a reachability filter. Its CVE lookup is component and version based, like Grype.

### Research and commercial work found in the gate search

| Work | What it does | Published number | Relevance |
|---|---|---|---|
| **VPChecker**, Patel, Snit, Polychronakis, ACSAC 2025 ([paper](https://www3.cs.stonybrook.edu/~mikepo/papers/supply.acsac25.pdf), [code](https://github.com/harshvp1621/VPChecker)) | Function-level call graphs (Sysfilter) of 24k+ Debian C/C++ ELF64 binaries. CVEs localised to functions via fix commits. A CVE in a shared library counts only if the vulnerable function is reachable from the program | 28% fewer binaries flagged per CVE; 30% fewer CVEs per binary (510 CVEs) | **Direct prior art for the core idea.** See the gap below |
| FKIE kernel attribution ([arXiv 2209.05217](https://arxiv.org/abs/2209.05217)) | Kernel CVE filtering by dry-build + file references in descriptions | Reports high false-positive rates for version-only matching | Kernel only; already in EMBA S26 |
| SBOM reality-check study ([arXiv 2511.20313](https://arxiv.org/html/2511.20313v2)) | Metadata-driven reachability for Go | 74.4% reduction in a Go case study | Not C/C++, not firmware |
| Finite State (commercial) | Claims binary-level reachability for firmware | No independent number found | Marketing claim; not reproducible |

## 5. The gap FirmSift fills (after the prior-art review gate)

VPChecker shows the idea works for desktop Linux binaries. What it does **not** do, and what FirmSift does:

| VPChecker (Debian) | FirmSift (firmware) |
|---|---|
| x86-64 only (Sysfilter) | MIPS and ARM; the call graph comes from Ghidra 12.2 headless, with address-taken functions handled conservatively |
| Debug symbols where Debian ships them (57% of packages) | Stripped embedded binaries; partial symbols from dynamic tables only |
| CVEs in shared libraries only; 63 CVEs in main executables excluded | Executables too, including multi-call binaries (BusyBox) and statically linked code where detectable |
| Exact package versions from Debian metadata | Version identification is itself uncertain; FirmSift fixes OpenWrt→upstream versions and CPEs (section 3) and records confidence |
| Measures call-graph precision (vs an LLVM graph); does not check whether dropped CVEs were truly unexploitable | Measures **recall** against **version-diff ground truth**: CVEs fixed in a later OpenWrt release were present before |
| CVE→function via fix-commit links (51% of CVEs had none and were dropped) | Same method, plus a description fallback. CVEs with neither stay at component level and are **never** filtered, and every bucket is counted |

**Positioning sentence:** *"VPChecker showed function-level reachability cuts CVE noise by about 30% on Debian. FirmSift asks whether that holds for stripped, cross-architecture firmware, and measures what it costs in missed vulnerabilities, using OpenWrt's own fix history as ground truth."*

Decision record: [ADR 0003](adr/0003-positioning-vs-prior-art.md).
