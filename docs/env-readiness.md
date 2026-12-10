# Environment readiness check (before the prior-art review)

Checked 2026-12-05 against `firmware-security-plan.md`. Host: Windows 11, 22 logical CPUs, 15.6 GB RAM, C: 57.7 GB free, D: 102.9 GB free. WSL2 Ubuntu 24.04 (Python 3.12.3).

## Tool status

| Need (plan section) | Status | Notes |
|---|---|---|
| git | OK 2.56 | Project folder is **not** a git repo yet |
| gh CLI | OK 2.79, authenticated | Enough for the prior-art review name check |
| Python 3.12 + uv | OK on Windows (uv 0.13.7, managed 3.12.16) | WSL has system 3.12.3 but **no uv** |
| ruff, mypy, pytest | Not global | Fine: they become uv dev dependencies |
| make | OK (Windows ezwinports 4.4.1; WSL GNU make) | Makefile recipes assume a POSIX shell, so run from WSL |
| Docker + Compose | Installed (29.5.3 / v5.1.4), **daemon not running** | Docker Desktop must be started; WSL integration is set to defaults |
| Node 24 / npm / pnpm | OK | Covers the React + Vite console |
| Java | JDK **25** (Temurin) | Correct version: Ghidra 12.2 (latest, 2026-10-22) sets `application.java.min=25`. The worker image pins Temurin 25 as well |
| Ghidra / pyghidra | **Missing** | Not on PATH, `GHIDRA_INSTALL_DIR` is unset |
| unblob | **Missing** (Windows + WSL) | Linux/macOS only. Its extractors (sasquatch, jefferson, ubireader, lz4, zstd) are also missing in WSL |
| binwalk | **Broken** in WSL | apt binwalk 2.3.4 crashes: `capstone` has no `CS_ARCH_ARM64` (a newer capstone shadows the old one) |
| 7z, unsquashfs, file, gcc | OK in WSL | gcc is useful for the binary analysis hand-compiled test binary |
| Syft, Grype, Trivy, cve-bin-tool | **Missing** | Used for the prior-art review prior-art check |
| EMBA, FACT | **Missing** | Linux only and heavy; the plan allows reading FACT's docs instead of installing it |
| Postgres, n8n, Prometheus, Grafana | Not installed locally | Not needed locally: all run as Compose services |
| Ollama | OK 0.32 (0.40 update available), model `qwen2.5:7b-instruct` | Runs on the Windows host, outside the WSL memory cap. Containers reach it at `host.docker.internal:11434` |
| LiteLLM | Missing | Fine: becomes a Python dependency |
| Hosted-model API key | **None found** | The triage writer's "hosted model for quality" needs a key in `.env`, or run local-only |
| NVD API key | **None found** | Without a key the NVD API is heavily rate-limited |
| QEMU | Missing | Stretch goal only |
| jq | Missing | Optional convenience |
| Network | OK | OSV, NVD, downloads.openwrt.org, Docker Hub, PyPI and GitHub all respond (405 from OSV and 401 from Docker Hub are the expected responses to a bare GET) |

## Follow-up checks (2026-12-05) and decisions

The decisions themselves are recorded in `firmware-security-plan.md`, section 1, "Environment decisions". Supporting data:

**RAM.** 15.6 GB of soldered LPDDR5x (8 x 2 GB), so it can't be upgraded. With WSL, Docker and Ollama all stopped, only ~6.2 GB is available. Windows plus the Claude app use the rest (~9.4 GB). The GPU is an Intel Arc iGPU sharing system RAM, so an Ollama 7B model takes ~5 GB of that same RAM. Raising the WSL cap to 10–12 GB (my first suggestion) would push Windows into heavy paging. Decision: keep the cap at 6 GB and design the stack to fit it.

**Disk.**

| Item | Size now |
|---|---|
| Docker data disk (`docker_data.vhdx`, C:) | 33.1 GB (existing images and volumes from other work) |
| Ubuntu distro disk (C:) | 13.8 GB |
| C: free / D: free | 58.6 GB / 102.9 GB |
| Ollama models | already on D: (`D:\ollama\models`) |

Image sizes from the registries (compressed): EMBA 2.0.5a 9.82 GB, n8n 0.41 GB, Grafana 0.31 GB, Postgres 0.12 GB, Prometheus 0.12 GB, Trivy 0.07 GB, Syft 0.03 GB, Grype 0.03 GB.

Estimated need on the Docker disk (estimates, not measurements):

| Item | Estimate |
|---|---|
| Worker image (unblob + Ghidra + JDK) | ~4 GB |
| Stack images | ~4 GB |
| Scanner vulnerability databases | ~3 GB |
| NVD mirror | ~3 GB |
| Corpus, extracted trees and analysis cache | ~8 GB |
| Build-cache headroom | ~10 GB |
| **Steady total** | **~30 GB** |
| EMBA, the prior-art review only (removable afterwards) | +~20–25 GB |

**CVE sources.** OSV vs NVD on four typical OpenWrt components:

| Component | OSV `pkg:generic` / `pkg:openwrt` | OSV, Debian ecosystem | NVD CPE |
|---|---|---|---|
| BusyBox 1.30.1 | 0 | 86 | 16 |
| dnsmasq 2.80 | 0 | 35 | 14 |
| OpenSSL 1.1.1d | 0 | 166 | 56 |
| Dropbear 2019.78 | 0 | 9 | 3 |

OSV's distro answers use Debian package versions, not upstream versions, so they are not usable directly. A name-only OSV query for BusyBox returned 520 hits mixed across distros. NVD's JSON 2.0 bulk feeds exist and are refreshed daily (2024 file: 25 MB gzipped, last modified 2026-12-05). Without an API key the NVD API is rate-limited (5 requests per 30 s from memory; the NVD page is script-rendered, so I couldn't confirm the figure). With bulk feeds the API isn't needed for matching at all.

**Tool versions (latest releases, 2026-12-05).**

| Tool | Version |
|---|---|
| unblob | 26.11.26 (`ghcr.io/onekey-sec/unblob:26.11.26`, amd64; needs Python ≥3.11) |
| Ghidra | 12.2 (Java ≥25) |
| pyghidra | 3.2.0 |
| binwalk v3 | 3.1.0 (2024-10-31, repo last pushed 2026-08) |
| EMBA | 2.0.5 |
| cve-bin-tool | 3.4 (2024-09; repo still active) |
| LIEF | 1.0.0 |
| pyelftools | 0.33 |
| LiteLLM | 1.112.2 |

## Setup actions for the user (not done)

- Start Docker Desktop. Then Settings → Resources → Advanced → **Disk image location** → choose an empty folder such as `D:\DockerDesktop` → Apply & restart. Docker moves the 33 GB disk itself.
- Optional: `docker system df` shows what the existing 33 GB holds before you prune anything.
- Optional: move the Ubuntu distro with `wsl --manage Ubuntu --move D:\WSL\Ubuntu` (supported by the installed WSL 2.6.3).
- Optional: raise `swap=` in `%UserProfile%\.wslconfig` from 2 GB to 4 GB as a cushion for Ghidra spikes.
- Install uv inside WSL Ubuntu.
- If wanted: a hosted-LLM API key, in `.env` only.
