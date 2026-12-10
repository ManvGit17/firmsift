# ADR 0001: Development environment and tooling

- Status: accepted
- Date: 2026-12-05
- Evidence: [`docs/env-readiness.md`](../env-readiness.md)

## Context
The development host is Windows 11 with WSL2 Ubuntu 24.04 and Docker Desktop. It has 15.6 GB of soldered RAM, of which ~6.2 GB is available with WSL and Docker stopped. The GPU is an Intel Arc iGPU sharing system RAM. C: has ~49 GB free after the prior-art review.

Firmware contains symlinks, device nodes, case-sensitive names and Unix permissions. The tools (unblob, Ghidra, scanners) are Linux-first.

## Decisions

| Decision | Reason |
|---|---|
| The repo lives in WSL (`~/firmsift`). Images live in `~/firmsift-data/` (WSL ext4). Extracted trees live only in Docker named volumes. | Windows drives mangle firmware filesystems, and bind mounts from Windows drives are slow. |
| Every external tool is a pinned container image: `ghcr.io/onekey-sec/unblob:26.11.26`, `anchore/syft:v1.57.2`, `anchore/grype:v0.122.1`, `aquasec/trivy:0.77.0`, and later a worker image with Ghidra 12.2 + Temurin JDK 25. | Reproducible versions, and the sandbox (`--network none`, read-only input, `--cap-drop ALL`, resource limits) comes with the container. |
| unblob is the only unpacker; no binwalk fallback. | unblob is actively released. binwalk v3's last release was Oct 2024, and the apt binwalk 2.3.4 in WSL crashes. |
| NVD CPE matching from NVD's JSON 2.0 bulk feeds (local mirror) is the primary CVE source; OSV is a cross-check. | OSV returned 0 for `pkg:generic`/`pkg:openwrt` firmware components and only answers through distro ecosystems with non-upstream versions. The NVD bulk feeds are refreshed daily, which avoids the API rate limit and makes runs deterministic. |
| Ghidra 12.2 with Java 25. | Ghidra 12.2's `application.properties` sets `application.java.min=25`. |
| Memory budget is designed for the 6 GB WSL cap: one Ghidra job at a time with explicit `-Xmx`; Prometheus/Grafana and n8n behind Compose profiles; Postgres as the job queue; never Ollama and Ghidra together. | RAM can't be upgraded, and Windows needs ~9.4 GB. |
| Docker's disk stays on C: (user decision). EMBA is not installed. | Its WSL installer adds a second Docker Engine in Ubuntu and needs 18+ GB, and its WSL support is experimental. EMBA was assessed from source instead (`docs/prior-art.md`). |

## Consequences
- `make` targets assume they run inside WSL.
- Every scan command in the repo carries the sandbox flags.
- Re-check pinned versions at the start of each stage.
- the prior-art review tool databases (Trivy 1.8 GB, cve-bin-tool 1.7 GB) can be deleted once no longer needed. Grype's (3.5 GB) is kept as an evaluation baseline.
