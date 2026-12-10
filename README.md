# FirmSift

**Firmware CVE triage that keeps only what is present and reachable.** FirmSift unpacks a router or IoT firmware image and builds a CycloneDX SBOM with correctly identified components. It matches CVEs from NVD, then checks the stripped binaries for whether each vulnerable function is actually there and reachable. The analyst gets a short, evidence-backed list instead of a long version-match dump.

[![FirmSift release diff: upgrading OpenWrt 19.07.10 to 24.10.8 fixes 3,479 CVEs, introduces 491 and leaves 438 open](docs/assets/console-diff.jpg)](docs/assets/console-diff.jpg)

<sub>The console's release diff: what a firmware upgrade actually fixed, introduced and left open.</sub>

**What it does**, end to end:

- sandboxed unpacking and inventory;
- component identification and a validated CycloneDX 1.6 SBOM;
- CVE matching against a verified, immutable NVD snapshot, saved as the pre-filter baseline;
- binary analysis with Ghidra headless: imports, functions, call graphs and reachability for the binaries of CVE-matched components, cached by hash;
- the reachability filter: a verdict with evidence for every version-matched CVE, from the rebuilt kernel configuration, the image's own symbols and BusyBox applets, and the call graphs;
- evaluation: recall, false-positive reduction and findings-per-image on six OpenWrt releases, every number from a committed script;
- configuration and hygiene checks over the extracted filesystem, each finding citing a file and line;
- an evidence-grounded triage writer that folds kept CVEs and hygiene findings into one report;
- a React console (image list, filterable findings, evidence drill-down) and a release-to-release diff, served by the API;
- n8n workflows for intake, human review and release watch.

## Where it fits

[VPChecker](https://github.com/harshvp1621/VPChecker) (ACSAC 2025) showed that function-level reachability cuts CVE reports by about 30% for Debian x86-64 binaries. FirmSift asks whether that holds for **stripped, cross-architecture firmware**, and it measures the cost in **missed vulnerabilities**, using OpenWrt's own fix history as ground truth.

The details are in [docs/prior-art.md](docs/prior-art.md), including hands-on results for unblob, Syft, Grype, Trivy and cve-bin-tool, and EMBA's verifier modules.

## Quickstart

```sh
cp .env.example .env    # then set POSTGRES_PASSWORD
make stack              # Postgres + API + console at http://127.0.0.1:8000/ui/
make worker             # another shell: the sandboxed analysis worker
```

`make demo` runs a guided walk-through on the already-ingested OpenWrt corpus (console + release
diff, no network needed). The full runbook — running every process on the host, sharing the data
directory, n8n, the security posture — is in [docs/deploy.md](docs/deploy.md). The sections below
build an image up one stage at a time.

## Development (WSL Ubuntu)

```sh
uv sync --locked      # dev environment (Python 3.12)
make check            # ruff + mypy --strict + pytest
cp .env.example .env  # then set POSTGRES_PASSWORD
make up               # Postgres (healthy) ; make down to stop
make fetch-sample     # download + verify the sample OpenWrt image into ~/firmsift-data/images
make pull-unblob      # the pinned unblob image, by digest
```

### Submit an image

```sh
make api              # terminal 1: intake API on 127.0.0.1:8000 (OpenAPI docs at /docs)
make worker           # terminal 2: sandboxed unpack worker, one job at a time

curl -F file=@$HOME/firmsift-data/images/<image>.bin 127.0.0.1:8000/jobs        # upload
curl -F url=https://downloads.openwrt.org/... -F sha256=<hex> 127.0.0.1:8000/jobs  # by URL
curl 127.0.0.1:8000/jobs/<id>                                   # queued → unpacking → walking → succeeded | failed
curl '127.0.0.1:8000/jobs/<id>/files?kind=binary&rootfs_only=true'  # binary|library|kernel_module|script|config|cert_key|symlink|other
make clean-jobs       # delete the extracted-tree volumes
```

### SBOM of an image

```sh
make fetch-corpus     # every image in eval/corpus/images.csv, SHA-256-verified
make sbom IMAGE=openwrt-19.07.10-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin
                      # unpack + identify, write ~/firmsift-data/sboms/<sha256>.cdx.json
make identify JOB=<id>  # re-run identification on a finished job's kept tree
curl '127.0.0.1:8000/jobs/<id>/components?with_cpe=true'
curl 127.0.0.1:8000/jobs/<id>/sbom                               # application/vnd.cyclonedx+json
uv run python eval/sbom_check.py <file.cdx.json>                 # score against the hand-checked truth
```

On the 10 hand-checked components of OpenWrt 19.07.10, `eval/sbom_check.py` scores FirmSift 10/10 and Syft 1/10 ([docs/sbom-handcheck.md](docs/sbom-handcheck.md)). How components, versions and confidence are decided: [ADR 0005](docs/adr/0005-identification-and-sbom.md).

### CVEs of an image

```sh
make nvd-sync         # mirror NVD's yearly feeds (SHA-256-checked), build the current SQLite snapshot
make cves IMAGE=openwrt-19.07.10-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin
                      # match, write ~/firmsift-data/cves/<sha256>.csv + .meta.json
make match JOB=<id>   # re-match a finished job (after a newer sync; SNAPSHOT=<id> to pin one)
curl '127.0.0.1:8000/jobs/<id>/cves?match_kind=in_range&min_score=7'
```

The baselines are in [eval/baselines/](eval/baselines/):

| Image | Version-matched pairs | Their unique CVEs |
|---|---|---|
| OpenWrt 19.07.10 | 10,484 | 5,586 |
| OpenWrt 24.10.8 | 1,925 | 1,395 |

NVD snapshot `b369373970a317f5`. NVD's own API agrees on every version-matched pair of both images ([docs/cve-matching.md](docs/cve-matching.md)). Every match says how strong its version evidence is: an unknown version is "needs review", never "affected" ([ADR 0006](docs/adr/0006-cve-matching.md)).

### Binaries of an image

```sh
make build-ghidra     # the Ghidra 12.2 image (JDK 25, checksum-pinned download), ~1 GB
make analyze JOB=<id>         # analyse a finished job's CVE-matched ELF files (ALL=1: every ELF)
make binary SHA=<sha256>      # imports, exports, call graph of one analysed file (DOT=1: Graphviz)
curl 127.0.0.1:8000/jobs/<id>/binaries
curl 127.0.0.1:8000/binaries/<sha256>
uv run python eval/binary_measure.py <job> --label NAME   # corpus measurement report
```

The worker runs this stage after matching (`FIRMSIFT_ANALYZE=matched`, the default). The results were hand-checked on MIPS binaries compiled here. On the two OpenWrt images, 3.4–3.5 % of call sites stay unresolved, and indirect calls are over-approximated Sysfilter-style. Most OpenWrt userland is MIPS16e, which FirmSift seeds explicitly, and reachability in MIPS16e code is not yet validated against ground truth. Numbers: [docs/binary-analysis.md](docs/binary-analysis.md); decisions: [ADR 0007](docs/adr/0007-binary-analysis.md).

### Filtered CVEs of an image

```sh
make refdata          # public reference data: OpenWrt tree at the tag, kernel + backports sources,
                      # vulns.git, upstream fix diffs (hash-checked) into ~/firmsift-data/refdata
make filter JOB=<id>  # re-run the filter, write ~/firmsift-data/cves/<sha256>.filtered.csv
make explain JOB=<id> CVE=CVE-2024-38582   # the evidence behind one verdict
curl '127.0.0.1:8000/jobs/<id>/cves?kept=true'        # what the analyst still has to look at
curl '127.0.0.1:8000/jobs/<id>/cves?verdict=not_built'
uv run python eval/filter_measure.py <job> --label NAME  # corpus measurement report
```

The worker runs the filter after the binary analysis (`FIRMSIFT_FILTER=on`). A CVE is downgraded only when every file or function its fix touched is shown to be outside this image: not compiled for it, not shipped, or absent. Anything uncertain is kept. Numbers come from `eval/reports/filter-*.json`:

| Image | Version-matched CVEs | Downgraded | Kernel export check |
|---|---|---|---|
| OpenWrt 19.07.10 | 5,586 | 2,539 (45.5%) | 99.22% agreement |
| OpenWrt 24.10.8 | 1,395 | 633 (45.4%) | 99.13% agreement |

Almost all downgrades are kernel CVEs. Config-based kernel filtering is established prior art: FirmSift's twist is rebuilding the config from OpenWrt's published files and checking it against the image's exported symbols. Most userland CVEs stay undecided, because a stripped binary doesn't name the functions their fixes touch. The hand-check found two unsafe BusyBox verdicts, both fixed. Evaluation measures recall (below). Details: [docs/reachability.md](docs/reachability.md); decisions: [ADR 0008](docs/adr/0008-reachability-filter.md).

### Evaluation: the three numbers

```sh
make eval-data   # network: corpus images, pipeline runs, refdata, OpenWrt's kernel-debug build truth
make eval        # offline: eval/run.py + eval/report.py -> eval/reports/report.md
```

From [eval/reports/report.md](eval/reports/report.md): six OpenWrt releases of one device (TP-Link Archer C7 v2), 19.07.10 to 25.12.6, unique CVEs per image.

| | Result |
|---|---|
| **Recall**: real vulnerabilities kept (code shipped, per the release's own build artefacts; fixed by a later release) | **2,049 / 2,049** (95% CI 99.8–100%) |
| **False positives removed** (version-matched, code not in the image) | **9,486 / 14,351 (66.1%)** |
| **Findings per image** | **3,711 → 1,993** on average (46.3% fewer) |

Against the other baselines, Syft → Grype reports 51 CVEs in all and keeps 31 of the 2,049 real ones. An EMBA-style description heuristic (S26/S118) verifies 107 of them. Truth labels about three quarters of the CVEs; the rest are counted as unknown and excluded from both sides. VPChecker's 28%/30% (Debian x86-64, per binary) is a different corpus and unit; FirmSift's cut is mostly kernel build configuration. Method: [ADR 0009](docs/adr/0009-evaluation.md); hand-check and limits (including a shared blind spot for the out-of-tree `ath10k-ct` driver): [docs/evaluation.md](docs/evaluation.md).

### Configuration and hygiene checks

Beyond CVEs, FirmSift runs rules over the extracted filesystem for the issues that actually get attackers in: default or weak passwords, exposed services, shipped private keys, weak crypto and world-writable files. Each finding cites the file and line. Secrets never leave the sandbox: a password hash is a classification, a weak-password hit is a wordlist name and line, a key is a digest.

```sh
make hygiene JOB=<job id|image>   # findings for one job
```

From [eval/reports/hygiene.md](eval/reports/hygiene.md): on IoTGoat v1.0 the checks produce **11 findings covering 6 of its 6 statically detectable planted issues** (hard-coded root and `iotgoatuser` hashes, the `iotgoatuser` password from the Mirai list, the insecure UPnP config, the open wifi, and a shipped LuCI database). The seventh, a compiled packaged backdoor, is a documented known miss that needs binary analysis. The six clean OpenWrt releases yield only 2–3 low-severity defaults each (empty first-boot root password, root SSH password auth, plain-HTTP admin). Method: [ADR 0010](docs/adr/0010-config-checks.md); hand-check: [docs/hygiene.md](docs/hygiene.md).

Each image is unpacked by unblob with no network, a read-only root, no capabilities, a non-root user, and memory/CPU/PID/file-size/time limits. The extracted tree lives only in a per-job Docker volume. See [ADR 0004](docs/adr/0004-intake-and-sandbox.md).

### Triage report

FirmSift folds a job's kept CVEs and hygiene findings into one short, evidence-grounded report: for each finding, what it is, why it was kept, a suggested action, and the exact evidence the tools produced.

```sh
make triage JOB=<job id|image>              # the default template writer: deterministic, no model
FIRMSIFT_TRIAGE=llm make triage JOB=<...>   # optional LiteLLM writer (uv sync --extra llm)
curl 127.0.0.1:8000/jobs/<id>/triage        # the same report as JSON
```

Grounding is the point, because a wrong auto-triage is worse than none. A note may name only the CVE ids the pipeline matched, and the severity and reachability verdict are copied from the pipeline, never from a model; firmware strings are wrapped as data, never instructions. A model that invents a CVE or "obeys" an injected instruction is rejected and the deterministic template note is used instead — pinned by the hallucination/injection tests. The LLM is optional and never runs on the worker path (the 6 GB budget; never alongside Ghidra). Method: [ADR 0011](docs/adr/0011-triage-writer.md); worked example and the grounding rules: [docs/triage.md](docs/triage.md).

### Console and release diff

A small React console, served by the API at `/ui`, lists the analysed images, shows a job's kept CVEs and hygiene findings with severity, confidence and the reachability verdict, and drills into the evidence behind each. Because a kernel image keeps thousands of undecided high-CVSS CVEs, the list has filters (severity, kind, reachable/present only) — that is what makes it readable.

[![FirmSift findings view: OpenWrt 19.07.10 filtered to the 416 present/reachable CVEs out of 3,917 kept](docs/assets/console-findings.jpg)](docs/assets/console-findings.jpg)

<sub>OpenWrt 19.07.10: the "reachable/present only" filter narrows 3,917 kept CVEs to the 416 shown present in the shipped binaries.</sub>

The console's centre is the **release-to-release diff**: what a newer firmware version fixed, introduced, or left open. It is classified server-side over each job's full kept set, so the console, the CLI and the docs all render the same answer.

```sh
make demo                                     # stack up, build console, print links, serve /ui
firmsift diff <older job> <newer job>         # the diff as Markdown (also GET /diff?base=&target=)
```

From a live run on 2026-12-10, OpenWrt **19.07.10 → 24.10.8** on the Archer C7 v2 reports **3479 CVEs fixed, 491 introduced, 438 still open, and 3 hygiene findings added** — the upgrade clears thousands of old kernel CVEs while a few newer ones appear. Method: [ADR 0012](docs/adr/0012-console-and-diff.md); views and the endpoint: [docs/console.md](docs/console.md).

Firmware is untrusted input and is never committed or redistributed: see [docs/legal.md](docs/legal.md).

### n8n: intake, review and release watch

Three self-hosted [n8n](https://n8n.io) workflows wire the pipeline into an event-driven loop, calling the intake API over HTTP — no analysis logic lives in n8n. A **watcher** polls the OpenWrt release index and submits a new version with no manual step; a **review** workflow hands an analyst the findings that need a human — the high-CVSS CVEs the filter left *undecided*, plus high-severity hygiene findings — as a card whose approve/dismiss links record a persisted decision (`POST /jobs/{id}/reviews`, a separate human layer that never overwrites the filter's verdict); a **release-watch** workflow diffs the two newest versions and alerts on what was fixed or introduced.

```sh
make up && make api        # the API n8n calls (worker in another shell)
make n8n-up                # start n8n on 127.0.0.1:5678, then import n8n/*.json
```

The exported workflows (`n8n/`) carry no credentials: every host comes from the environment and notifications post to a generic Slack/Telegram incoming-webhook URL. n8n sits behind a Compose profile, off by default and inside the 6 GB budget. Method: [ADR 0013](docs/adr/0013-n8n-integration.md); setup and the review loop: [docs/n8n.md](docs/n8n.md).

## Docs

- [Architecture](docs/architecture.md)
- [Deployment runbook](docs/deploy.md)
- [Why firmware CVE scanners cry wolf](docs/blog.md) — the write-up
- [Architecture decision records](docs/adr/)
- [n8n integration](docs/n8n.md)
- [Learning log](docs/learning-log.md)

## Licence

Apache-2.0
