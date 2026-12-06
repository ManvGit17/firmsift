# Architecture

Source of truth: section 1 of [PLAN.md](../PLAN.md), copied here at the end of Phase 0 (2026-12-05). Positioning: [ADR 0003](adr/0003-positioning-vs-prior-art.md). Environment: [ADR 0001](adr/0001-environment-and-tooling.md).


```mermaid
flowchart LR
  subgraph Intake["n8n: intake"]
    V[Vendor release page watcher] --> Q
    U[Manual upload / API] --> Q[(Job queue)]
  end
  Q --> UNP[unpacker<br/>unblob]
  UNP --> ID[component + version ID<br/>→ SBOM CycloneDX]
  ID --> CVE[CVE matcher<br/>NVD CPE feeds + OSV cross-check]
  UNP --> BIN[binary analysis<br/>Ghidra 12.2 headless]
  CVE --> REACH[reachability filter<br/>is the vulnerable symbol present & reachable?]
  BIN --> REACH
  UNP --> CFG[config / hygiene checks<br/>default creds, telnet, hard-coded keys, weak crypto]
  REACH --> RANK[rank & score<br/>confidence + severity]
  CFG --> RANK
  RANK --> LLM[LLM triage writer<br/>evidence-grounded report]
  LLM --> DB[(Postgres<br/>findings, SBOMs, history)]
  DB --> API[FastAPI]
  API --> UI[React report + diff view]
  subgraph Loop["n8n: human + watch"]
    API --> REV[analyst review card] --> API
    DB --> WATCH[new-release diff → alert]
  end
  subgraph Ops
    PR[Prometheus] --> GR[Grafana]
  end
```

### Components and the concept each one shows

| Component | Stack | Concept shown |
|---|---|---|
| `watcher` / intake | **n8n** workflows, webhook + schedule | Event-driven intake, release monitoring, queueing |
| `unpacker` | Python, **unblob** (pinned image, no binwalk fallback), in a locked-down container | Firmware formats, nested archives, filesystem extraction |
| `identifier` | Python, version heuristics, **CycloneDX** output | Software bill of materials, component identification |
| `cve-matcher` | Python, **NVD** CPE matching from the JSON 2.0 bulk feeds (local mirror); **OSV** as a cross-check only | CVE data, version-range matching, CPE/PURL |
| `binary-analysis` | **Ghidra 12.2** headless (JDK 25), pyghidra | Reverse engineering at intuition level: symbols, call graph, imports |
| `reachability` | Python | **The core idea:** is the vulnerable function actually in the binary, and reachable from an entry point? This is what removes the false positives |
| `config-checks` | Python rules | Default credentials, exposed services, hard-coded secrets, weak crypto |
| `scorer` | Python | Confidence + severity ranking; calibrated so "high" means high |
| `triage-writer` | **LiteLLM** (local Ollama + a hosted model), structured outputs | Grounded report generation; must cite tool evidence, never invent a CVE |
| `api` | FastAPI, Pydantic | Typed API, report + release diff |
| `console` | React + TypeScript | Finding list, evidence drill-down, release-to-release diff |
| `store` | Postgres | Findings, SBOMs, run history for diffs |
| `eval` | Python | The noise-reduction and recall numbers (section 2) |
| `ops` | Prometheus, Grafana, Docker Compose | Observability, one-command run |

### Environment decisions (checked 2026-12-05, see `docs/env-readiness.md`)

| Decision | Why |
|---|---|
| **Repo lives in the WSL Ubuntu filesystem** (e.g. `~/firmsift`), not on a Windows drive. **Unpacked firmware lives only in Docker named volumes**, never in a host folder. | Extracted images contain symlinks, device nodes, case-sensitive names and Unix permissions that NTFS mangles; Windows bind mounts are also slow. |
| **Every external tool is a pinned container image**, not a host install: `ghcr.io/onekey-sec/unblob:26.11.26`; a custom worker image with Ghidra 12.2 + Temurin JDK 25 + pyghidra; `anchore/syft`, `anchore/grype`, `aquasec/trivy`, `embeddedanalyzer/emba` for the Phase 0 comparison only. Re-check versions when each phase starts. | Reproducible versions, and the Phase 1 sandbox (`--network none`, read-only input, CPU/memory/time limits) comes with the container. |
| **unblob only, no binwalk fallback.** Unpack failures are recorded as findings about coverage, not hidden. | unblob is actively released (26.11.26, Nov 2026). binwalk v3's last release was v3.1.0 (Oct 2024), and the apt binwalk 2.3.4 in WSL is broken. A second unpacker doubles the sandbox surface for little gain. |
| **CVE matching uses NVD CPE matching as the primary source, from NVD's daily JSON 2.0 bulk feeds mirrored locally. OSV is a cross-check only.** | Tested on BusyBox 1.30.1, dnsmasq 2.80, OpenSSL 1.1.1d and Dropbear 2019.78. OSV returned **0** for `pkg:generic` and `pkg:openwrt` PURLs. It only answers through distro ecosystems (Debian etc.), whose version schemes don't match upstream firmware versions, or through name-only queries (520 mixed-distro hits for BusyBox). NVD CPE matching returned 16 / 14 / 56 / 3 CVEs. Bulk feeds avoid the API rate limit and make runs deterministic. |
| **Ghidra 12.2 needs Java 25 or newer** (`application.java.min=25` in the 12.2 `application.properties`) and supports Python 3.9–3.15 for pyghidra. | The worker image pins Temurin 25. |
| **Memory budget: design to fit inside the current 6 GB WSL cap.** Run one Ghidra job at a time with an explicit `-Xmx` (≈3 GB). Prometheus + Grafana and n8n sit behind Compose profiles and are off by default. Use Postgres as the job queue (no Redis). Run EMBA alone with the stack down. Never run Ollama triage at the same time as Ghidra. | The host has 15.6 GB of soldered RAM (not upgradable) and only ~6 GB available with WSL and Docker stopped. Ollama runs on the Windows side and loads a 7B model (~5 GB) into system RAM because the iGPU shares it. |
| **Docker's disk image stays on C:** (user decision 2026-12-05). EMBA is not installed: it was covered from its source in Phase 0. | Phase 0 used ~10 GB, leaving 49 GB free on C:. The rest of the project is estimated at ~20–25 GB steady, ~30 GB peak. Trivy and cve-bin-tool data (~3.5 GB) can be removed after Phase 0. |


## Phase 1 as built: intake and sandboxed unpacking

```mermaid
flowchart LR
  C[client / n8n] -->|POST /jobs: upload, or url + sha256| API[FastAPI intake<br/>127.0.0.1:8000]
  API -->|stream + SHA-256| ST[(~/firmsift-data/store/&lt;sha256&gt;<br/>0444)]
  API -->|status=queued| PG[(Postgres: jobs, job_files)]
  W[worker, 1 job at a time] -->|claim: FOR UPDATE SKIP LOCKED| PG
  W -->|url jobs: https + host allowlist + SHA-256| ST
  W -->|docker run, sandboxed| UB[unblob 26.11.26<br/>by digest]
  ST -->|bind mount, read-only| UB
  UB -->|extract| V[(volume firmsift-job-&lt;id&gt;)]
  V -->|read-only| WK[walker: python3 -I walk.py<br/>same image, sandboxed]
  WK -->|JSON inventory| W
  W -->|files + summary, or error_code| PG
```

| Piece | Code |
|---|---|
| API (`/jobs`, `/jobs/{id}`, `/jobs/{id}/files`, `/healthz`) | `firmsift/intake/api.py` |
| Image store, URL fetch with SSRF guard | `firmsift/intake/store.py`, `firmsift/intake/fetch.py` |
| Schema, migrations, job repository and queue | `firmsift/store/` |
| The one `docker run` builder with every isolation flag | `firmsift/unpack/sandbox.py` |
| unblob and walker steps | `firmsift/unpack/unblob.py`, `firmsift/unpack/walk.py` |
| Worker loop | `firmsift/unpack/worker.py` |

Job states: `queued → (fetching) → unpacking → walking → succeeded | failed`. A failed job carries an `error_code`:

| `error_code` | Meaning |
|---|---|
| `no_rootfs` | unblob recognised no root filesystem (junk, truncated, unsupported) |
| `unpack_timeout`, `unpack_oom`, `unpack_error` | unblob hit a limit or exited non-zero |
| `walk_timeout`, `walk_oom`, `walk_error` | the same for the walker |
| `fetch_failed`, `hash_mismatch` | URL job download failed, or its bytes did not match the given SHA-256 |
| `image_missing` | the stored image disappeared |
| `worker_restarted` | the worker stopped mid-job |
| `internal_error` | a bug: the job still ends cleanly |

Decisions and residual risks: [ADR 0004](adr/0004-intake-and-sandbox.md).


## Phase 2 as built: component identification and the SBOM

```mermaid
flowchart LR
  W[worker] -->|after walking: status identifying| SC[scanner: python3 -I scan.py<br/>unblob image, sandboxed]
  V[(volume firmsift-job-&lt;id&gt;)] -->|read-only| SC
  SC -->|JSON evidence: os-release, opkg/dpkg DB,<br/>module dirs, version banners| W
  W --> RES[resolve: catalog.toml + versions.py<br/>+ ELF interpreter from job_files]
  RES --> CDX[CycloneDX 1.6<br/>strict schema validation]
  RES -->|components| PG[(Postgres: components, sboms)]
  CDX --> PG
  PG --> API[GET /jobs/id/components<br/>GET /jobs/id/sbom]
```

| Piece | Code |
|---|---|
| Sandbox-side evidence collector | `firmsift/identify/scan.py` |
| The stage: sandbox spec, `build`, `identify` | `firmsift/identify/stage.py` |
| OpenWrt version parsing (release suffix, snapshots, kernel and kmod) | `firmsift/identify/versions.py` |
| Reviewed source-package → upstream/CPE map | `firmsift/identify/catalog.toml`, `catalog.py` |
| Evidence → components, confidence, CPE provenance | `firmsift/identify/resolve.py` |
| SBOM document and validation | `firmsift/identify/cyclonedx.py` |
| CLI: `firmsift sbom <image>`, `firmsift identify <job>` | `firmsift/__main__.py` |
| Hand-check scoring | `eval/sbom_check.py`, `eval/groundtruth/` |

Job states: `queued → (fetching) → unpacking → walking → identifying → succeeded | failed`.

New `error_code` values:

| `error_code` | Meaning |
|---|---|
| `identify_timeout`, `identify_oom`, `identify_error` | the scanner hit a limit or crashed |
| `sbom_invalid` | the built document failed CycloneDX schema validation (a bug) |

Finding zero components is not a failure: the job gets an empty SBOM and a coverage warning.

Decisions, the confidence scale and limitations: [ADR 0005](adr/0005-identification-and-sbom.md). Hand-check: [sbom-handcheck.md](sbom-handcheck.md).

## Phase 3 as built: CVE matching, the pre-filter baseline

```mermaid
flowchart LR
  NVD[nvd.nist.gov yearly feeds<br/>+ .meta SHA-256] -->|make nvd-sync: https, allowlist,<br/>size caps, hash check| FEEDS[(~/firmsift-data/nvd/feeds)]
  FEEDS -->|ijson stream| SNAP[(snapshot-&lt;id&gt;.sqlite<br/>read-only, immutable)]
  W[worker] -->|after identifying: status matching| M[match.py: configurations,<br/>version.py comparator]
  SNAP --> M
  PG[(Postgres: components)] --> M
  M -->|cve_matches + summary.cve| PG2[(Postgres)]
  PG2 --> API[GET /jobs/id/cves]
  PG2 --> CSV[firmsift cves: baseline CSV<br/>+ .meta.json]
```

| Piece | Code |
|---|---|
| Feed sync, verification, snapshot build, `current` pointer | `firmsift/cve/feeds.py` |
| Snapshot schema and read-only access | `firmsift/cve/store.py` |
| Version comparator (refuses rather than guesses) | `firmsift/cve/version.py` |
| Configuration evaluation, match kinds, summary | `firmsift/cve/match.py` |
| The stage, and baseline CSV/meta writing | `firmsift/cve/stage.py` |
| CLI: `firmsift nvd-sync`, `match <job>`, `cves <image\|job>` | `firmsift/__main__.py` |
| Oracle cross-check against the NVD API | `eval/nvd_api_crosscheck.py` |

Job states: `queued → (fetching) → unpacking → walking → identifying → matching → succeeded | failed`.

With no snapshot, matching is skipped (`summary.cve.status = "skipped"` plus a warning) and the job still succeeds. New `error_code` values: `match_error` (the snapshot file is unreadable) and `snapshot_missing` (a named snapshot doesn't exist, or `firmsift match` was run with none).

Decisions, results and limitations: [ADR 0006](adr/0006-cve-matching.md). Hand-check and oracle: [cve-matching.md](cve-matching.md).

## Phase 4 as built: binary analysis (functions, call graphs, reachability)

```mermaid
flowchart LR
  W[worker] -->|after matching: status analyzing| SEL[stage.py: ELF files of components<br/>with exact/in_range CVEs, by SHA-256]
  SEL -->|cache hit| PG[(Postgres: binary_analyses<br/>sha256 + analyzer id)]
  SEL -->|miss| ES[elfscan.py in the unblob sandbox:<br/>dynamic segment, GOT, code pointers]
  ES -->|seeds.json| GH[firmsift/ghidra:12.2 sandbox:<br/>FirmSiftSeed pre-script, auto-analysis,<br/>FirmSiftExport post-script]
  GH -->|FIRMSIFT-JSON lines, Pydantic| AN[analysis.py: combine, rebase,<br/>address-taken, roots, limits]
  ES --> AN
  AN --> PG
  PG --> API[GET /jobs/id/binaries<br/>GET /binaries/sha256]
  PG --> CG[callgraph.py: reachability,<br/>Sysfilter over-approximation]
```

| Piece | Code |
|---|---|
| ELF reader (sandbox side, standard library only) | `firmsift/binary/elfscan.py` |
| Ghidra scripts: seeding before analysis, JSON export | `firmsift/binary/scripts/FirmSiftSeed.java`, `FirmSiftExport.java` |
| Ghidra image (JDK 25, checksum-pinned Ghidra 12.2) | `infra/ghidra/Dockerfile` |
| Sandbox specs, output parsing and validation | `firmsift/binary/ghidra.py`, `firmsift/binary/raw.py` |
| Combining both views into one `BinaryAnalysis` | `firmsift/binary/analysis.py` |
| Reachability and Graphviz output | `firmsift/binary/callgraph.py` |
| File selection, analyser ids, cache, the stage | `firmsift/binary/stage.py`, `firmsift/store/binaries.py` |
| CLI: `firmsift analyze <job> [--all]`, `binary <sha256> [--dot]` | `firmsift/__main__.py` |
| Fixture binaries with hand-written truth | `tests/fixtures/binaries/` |
| Corpus measurement | `eval/binary_measure.py` |

Job states: `queued → (fetching) → unpacking → walking → identifying → matching → analyzing → succeeded | failed`.

A failed or timed-out analysis never fails the job: it is stored with that status and the job summary gets a warning. Reachability over a failed analysis, or a kernel module, is *undecided*: every function counts as reachable.

Decisions and limitations: [ADR 0007](adr/0007-binary-analysis.md). Hand-check and corpus measurements: [binary-analysis.md](binary-analysis.md).

## Phase 5 as built: the reachability filter

```mermaid
flowchart LR
  RD[make refdata: OpenWrt tree at the tag,<br/>kernel + backports tarballs, vulns.git,<br/>fix diffs; hash-checked] --> IDX[(~/firmsift-data/refdata:<br/>derived indexes + manifest)]
  W[worker] -->|after analyzing: status filtering| ST[reachability/stage.py]
  IDX --> ST
  ST -->|elfscan.py + strscan.py<br/>in the unblob sandbox| SB[linkage of every ELF,<br/>kernel export names,<br/>BusyBox applets]
  SB --> ST
  PG[(Postgres: components,<br/>cve_matches, binary_analyses)] --> ST
  ST --> K[kernel.py + kbuild.py:<br/>config + Makefiles]
  ST --> U[userland.py + fixes.py:<br/>parts, linkage, applets,<br/>call graphs]
  K --> V[(cve_verdicts +<br/>summary.filter)]
  U --> V
  V --> API[GET /jobs/id/cves<br/>?kept= ?verdict=]
  V --> CLI[firmsift filter / explain]
```

| Piece | Code |
|---|---|
| Reference data: fetch, hash-check, index, manifest | `firmsift/reachability/refdata.py` |
| Kconfig-aware configuration and Kbuild evaluator | `firmsift/reachability/kbuild.py` |
| Kernel tier, CNA version data, export validation | `firmsift/reachability/kernel.py` |
| Fix-diff and description parsing, upstream filter | `firmsift/reachability/fixes.py` |
| Userland tiers | `firmsift/reachability/userland.py` |
| Sandboxed name reader (kernel exports, applets) | `firmsift/reachability/strscan.py`, `names.py` |
| The stage, summaries, filtered CSV rows | `firmsift/reachability/stage.py` |
| Verdict storage | `firmsift/store/verdicts.py`, migration `005_cve_verdicts.sql` |
| CLI: `firmsift refdata`, `filter <job>`, `explain <job> <cve>` | `firmsift/__main__.py` |
| Corpus measurement | `eval/filter_measure.py` |

Job states: `queued → (fetching) → unpacking → walking → identifying → matching → analyzing → filtering → succeeded | failed`.

A filter error never fails the job: its pairs become `undecided`, and `summary.filter.limits` says why. Missing reference data is a limit ("run `make refdata`"), never a guess. Re-matching a job deletes its verdicts, because they belong to the old matches.

Decisions: [ADR 0008](adr/0008-reachability-filter.md). Results and hand-check: [reachability.md](reachability.md).
