# Firmware Security Pipeline — build plan

### An end-to-end pipeline that turns a firmware image into a short list of vulnerabilities that actually matter, not 400 CVE matches

> **Written to be executed by Claude Code.** Copy this file into an empty repo as `PLAN.md`. Run one phase per session in plan mode, approve the plan, then let it build. Do the **Learning Checkpoint** yourself after each phase, since you will defend this in interviews.

Plan written 2026-12-05. Working name is **FirmSift**; the real name is chosen in Phase 0.

---

## 0. Why this project

**One-line pitch:** *"Drop in a router or IoT firmware image. The pipeline unpacks it, builds a software bill of materials, matches known CVEs, then checks inside the stripped binaries whether each vulnerable function is actually present and reachable, so what reaches the analyst is the handful of real, exploitable issues with evidence, not the hundreds a plain scanner prints."*

**Why it is worth building**

| Reason | Detail |
|---|---|
| A real, unsolved pain | SBOM and CVE scanners are famous for false positives: a library version matches a CVE, but the vulnerable code was never compiled in, or cannot be reached. Teams drown in noise. Narrowing that is genuinely valued. |
| Plays to your edge | Security background (CNS TA, cyber-infra internship, SSRF lab, CTF work). Few AI-track students can show binary analysis and supply-chain security. |
| Distinct from everything you have built | log-firewall is about LLM agents reading text; this is about binaries and supply chains. PRism is source code; this is compiled firmware with no source. StudyMate is document RAG. No overlap. |
| It has a measurable headline | "Cut CVE false positives by **[X]%** versus plain SBOM matching while keeping **[Y]%** of the real, fixed-later vulnerabilities," measured on firmware whose true vulnerabilities are public (section 2). |
| JD fit | Product security, embedded / IoT security, DevSecOps, supply-chain security. Aligns with the NAGRA application in your resumes folder (its group works in IoT and device security). |
| n8n earns its place | n8n is the intake, the human-in-the-loop review, and the watch-and-alert loop over vendor releases — not a bolt-on. |

**The honest risk, addressed in Phase 0.** Mature open-source tools already do parts of this: **EMBA** and **FACT** (firmware analysis frameworks), **cve-bin-tool** (binary CVE matching), **unblob**/**binwalk** (unpacking), **Syft**/**Trivy** (SBOM + CVE). This project is **not** a new scanner. Its contribution is the **reachability / exploitability filter and the measured noise-reduction number** on top of those tools, plus the end-to-end pipeline with human triage and release monitoring. Phase 0 confirms the gap and, if a tool already publishes this exact reduction, narrows scope before any code is written.

**Phase 0 outcome (2026-12-05): repositioned, see `docs/adr/0003-positioning-vs-prior-art.md` and `docs/prior-art.md`.**
- **VPChecker** (Patel, Snit, Polychronakis, ACSAC 2025) already shows function-level reachability for C/C++ userspace. It cut CVEs per binary by 30% across 24k Debian x86-64 binaries.
- **EMBA's S26/S118 modules** tag kernel and BusyBox CVEs as "verified" using text heuristics.
- FirmSift's contribution is therefore narrowed to **VPChecker-style reachability for firmware**:
  - stripped, cross-architecture (MIPS/ARM) binaries;
  - CVEs in executables as well as libraries, including BusyBox-style multi-call binaries;
  - accurate identification of embedded components;
  - a **recall** measurement against version-diff ground truth, which no prior work reports.
- Hands-on finding: on OpenWrt 19.07.10, off-the-shelf tools **under-report** (Grype 17 CVEs, all BusyBox; Trivy 0; cve-bin-tool 3.4 0) because component identification fails. Correct identification (Phase 2) is a prerequisite for the noise the filter removes.

**What this project owns, so it stays distinct from your others**

| This project | Not this project |
|---|---|
| Compiled firmware, stripped binaries, supply-chain / SBOM | Source-code review belongs to PRism |
| CVE reachability in binaries, config weaknesses | LLM-agent prompt-injection defence belongs to log-firewall |
| An LLM that writes a triage report grounded in tool evidence | Document RAG belongs to StudyMate.AI |
| n8n for firmware intake, triage approval, release watch | Social publishing n8n would belong elsewhere |

**Out of scope, said plainly:** writing exploits or proof-of-concept attacks; dynamic emulation of every device (optional stretch only); firmware you are not allowed to analyse (use only vendor images that are publicly and freely distributed, and say so).

---

## 1. Architecture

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

---

## 2. Data & how the headline number is measured

**The hard part of any security tool is proving it works.** This project measures itself on firmware whose real vulnerabilities are publicly known.

| Source | Use |
|---|---|
| **OpenWrt** release history (freely distributed images across many versions) | Ground truth by **version diffing**: a CVE fixed in version N+1 was really present in version N. Run the pipeline on old images and check it flags what was later fixed. |
| **Vendor images that are public and free to download** (home routers, IP cameras) | Realistic unpacking and config-hygiene checks. Record exactly which images, and that they are publicly distributed. |
| **NVD** (JSON 2.0 bulk feeds, mirrored locally) + **OSV** cross-check | CVE data for matching; the mirror snapshot date is recorded with every eval run. |
| **Known-vulnerable test firmware** (e.g. DVRF, IoTGoat, or similar deliberately vulnerable images) | End-to-end correctness: the pipeline must find the planted issues. |

**The metric, three numbers:**
1. **Recall:** of the vulnerabilities that were really present (fixed in a later version, or planted), how many did the pipeline keep?
2. **Noise reduction:** false-positive CVE matches removed by the reachability filter, versus plain SBOM-to-CVE matching, at the same recall.
3. **Analyst time proxy:** findings per image before and after the filter.

*"On [N] OpenWrt images across [M] versions, the reachability filter removed [X]% of SBOM CVE false positives while keeping [Y]% of vulnerabilities that a later release actually fixed."* That is a sentence an interviewer at a security company will stop on.

**Never fabricate a number.** Every figure in the README comes from a committed script in `eval/` that was actually run, with the image list and commit recorded.

---

## 3. Repository layout

```
firmsift/
├── PLAN.md  CLAUDE.md  docker-compose.yml  Makefile  .env.example
├── docs/{architecture.md, adr/, learning-log.md, prior-art.md, legal.md}
├── firmsift/
│   ├── intake/          # API + job model; n8n calls this
│   ├── unpack/          # unblob/binwalk wrapper, sandbox runner
│   ├── identify/        # component+version → CycloneDX SBOM
│   ├── cve/             # OSV/NVD matching, local cache
│   ├── binary/          # Ghidra headless scripts, symbol+callgraph extract
│   ├── reachability/    # the filter: present? reachable?
│   ├── config_checks/   # credential/service/secret/crypto rules
│   ├── score/           # ranking + calibration
│   ├── triage/          # LiteLLM report writer, prompts, schemas
│   └── schemas.py       # Pydantic: Finding, SBOM, Report
├── n8n/                 # exported workflow JSON (no credentials): intake, review, release-watch
├── console/             # React + Vite
├── eval/
│   ├── corpus/          # image list with URLs + hashes (not the images themselves)
│   ├── groundtruth/     # version-diff truth, planted-bug truth
│   ├── run.py  report.py
│   └── reports/
├── infra/{grafana, prometheus}
└── .github/workflows/
```

---

## 4. Phases

Every phase ends with: tests green, `make up` working for the relevant services, a commit, an ADR for any real decision, and a Learning Checkpoint.

### Phase 0: Prior art, legality, scaffold (1 day, mostly not code)
- **Prior-art check.** Install and actually run **EMBA**, **FACT** (or read its docs), **cve-bin-tool**, **Syft + Grype/Trivy**, **unblob** on one sample image. Write `docs/prior-art.md`: what each does, where each stops, and precisely what FirmSift adds (the reachability filter and the measured reduction). **If one of them already ships reachability filtering with a published reduction number, stop and tell me before building; the project then becomes a benchmark of those tools instead.**
- **Legality note** (`docs/legal.md`): only use firmware that is publicly and freely distributed by the vendor or project; record the source URL and hash of every image; never redistribute the images in the repo (store URLs + hashes in `eval/corpus/`, download by script). Analysis of lawfully obtained firmware for security research is the intent; write that down.
- **Name** check on GitHub and PyPI; three candidates.
- Repo scaffold: Python 3.12 + `uv`, ruff, mypy, pytest, Docker Compose, CI skeleton, licence (Apache-2.0), `CLAUDE.md` (section 7).
- **Done when:** `docs/prior-art.md` has real hands-on findings, `docs/legal.md` exists, CI is green on a placeholder test.
- **Learning checkpoint:** explain the false-positive problem in SBOM scanning in your own words, and what "reachable" means for a vulnerability.

### Phase 1: Intake + unpacking in a sandbox (2–3 days)
- FastAPI intake: submit an image (upload or URL+hash), create a job, store status. This is the API n8n will call.
- **Unpacker** using unblob (no fallback; see Environment decisions) in a **locked-down container**: no network, read-only input, CPU/memory/time limits, output to a scratch volume. Firmware is untrusted input — treat it like the downloaded-archive rule (own directory, pass paths as arguments, never execute anything from inside the extracted tree).
- Walk the extracted filesystem: list binaries, libraries, scripts, config files, certificates/keys.
- **Done when:** submitting an OpenWrt image unpacks it and lists its root filesystem; a malformed/junk image fails cleanly with an error, not a crash; the sandbox has no network (add a test).
- **Learning checkpoint:** firmware image formats, why unpacking is recursive, why the sandbox matters.

### Phase 2: Component identification + SBOM (2 days)
- Identify components and versions (package databases like opkg/dpkg when present; version strings and heuristics when not) and emit a **CycloneDX** SBOM with PURLs.
- Record confidence per component (a version from a package DB is certain; one scraped from a banner string is not).
- **Map OpenWrt package versions to upstream versions and correct CPEs.**
  - Strip the release suffix: `dnsmasq 2.80-16.3` → `2.80`.
  - Use a curated vendor/product map: Dropbear → `dropbear_ssh_project:dropbear_ssh`, OpenWrt `libc` → musl.
  - Phase 0 showed Syft gets these wrong and Grype then misses most CVEs.
  - Test the mapping against the Phase 0 Syft output in `docs/prior-art/syft.txt`.
- **Done when:** the SBOM for a known image lists its main components with versions, hand-checked against 10 components; `make sbom IMAGE=...` writes valid CycloneDX.
- **Learning checkpoint:** what an SBOM is, PURL vs CPE, why version identification is uncertain in firmware.

### Phase 3: CVE matching (1–2 days)
- Match SBOM components to CVEs via **NVD CPE configurations** from a local mirror of the NVD JSON 2.0 bulk feeds, so runs are reproducible and offline-capable; use **OSV** as a cross-check where a component maps to an OSV ecosystem. Handle version ranges correctly (CPE `versionStartIncluding`/`versionEndExcluding` etc.).
- This is the **noisy baseline** on purpose — it will over-report. That is the number Phase 5 improves on.
- **Done when:** an old image produces a CVE list; the list is saved as the "pre-filter" baseline for eval; matching is deterministic given the cache.
- **Learning checkpoint:** how CVE version ranges work and why naive matching over-reports.

### Phase 4: Binary analysis (3–4 days, the technically hard phase)
- **Ghidra 12.2 headless** (JDK 25, one job at a time, explicit `-Xmx`; angr only if Ghidra proves too heavy) to, per binary: list exported/imported symbols, build an intra-binary call graph, and detect statically linked library functions where possible.
- Keep it robust: many binaries are stripped; record what could and could not be determined, and never claim certainty you do not have.
- **Indirect calls:** Ghidra does not resolve indirect-call targets, so without help it reports address-taken functions as "uncalled". VPChecker documents this and chose Sysfilter, which is x86-64 only, for that reason. Record every **address-taken function** per binary, and connect every indirect call site to all of them (sound over-approximation, Sysfilter-style).
- Cache analysis results keyed by binary hash (Ghidra is slow).
- **Done when:** for a chosen binary, the tool lists its imports and a call graph, hand-verified on a small binary you compiled yourself; results cache and re-use by hash.
- **Learning checkpoint:** symbols, imports vs internal functions, call graphs, what "stripped" removes, where static analysis gives up.

### Phase 5: The reachability filter — the core contribution (3–4 days)
- For each CVE-matched component, decide: **is the vulnerable functionality actually present in the shipped binary, and reachable?** Tiers, from cheap to strong:
  1. **Component present but unused** (library on disk, not linked by any binary) → downgrade.
  2. **Linked but vulnerable symbol absent** (function not imported/defined) → strong downgrade.
  3. **Symbol present but not reachable** from any entry point in the call graph → downgrade.
  4. **Present and reachable** → keep, high confidence.
  - Be honest about limits in an ADR: indirect calls, dynamic dispatch and partial symbols make this best-effort, not proof. Record a confidence, never a false certainty.
  - **Safety rule:** an address-taken function, or any function whose reachability could not be decided, counts as **reachable**. Wrongly dropping a real CVE is the expensive error, so the filter only downgrades what it can positively show is absent or unreachable.
  - CVE → vulnerable function: use the functions touched by the fix commits linked from the CVE record (VPChecker's method). Fall back to the CVE description. With neither, the CVE stays at component level and is not filtered. Report how many CVEs fall into each bucket.
- **Done when:** on the eval corpus, the filter measurably reduces false positives (Phase 6 quantifies it) and a unit test shows each tier firing on a crafted case.
- **Learning checkpoint:** explain each tier and one case where it would be wrong.

### Phase 6: Evaluation — this phase produces the resume number (2–3 days)
- Build ground truth (section 2): version-diff truth from OpenWrt releases, plus planted-bug truth from a deliberately vulnerable image.
- `eval/run.py`: run the full pipeline across the corpus; `eval/report.py`: compute recall, false-positive reduction vs the Phase 3 baseline, and findings-per-image before/after.
- **Baselines in the report:**
  1. Syft → Grype as shipped.
  2. FirmSift's own correct-identification + NVD CPE matching, with no filter (the "noisy baseline").
  3. EMBA-style description heuristics for the kernel and BusyBox.
  4. FirmSift's reachability filter.

  Compare the reduction from 2 to 4 with VPChecker's published 28%/30% (Debian x86-64), stating plainly that the corpora differ.
- Record the corpus (URLs + hashes), tool versions and commit in the report.
- **Done when:** `make eval` reproduces `eval/reports/report.md` with the three numbers and the exact command.
- **Learning checkpoint:** why version-diffing gives real ground truth; precision/recall trade-off for a security analyst (missing a real bug vs one more false alarm).

### Phase 7: Config / hygiene checks (1–2 days)
- Rules over the extracted filesystem: default or weak credentials in `/etc/passwd`/`shadow`, exposed services (telnet/old SSH/http admin), hard-coded private keys and certificates, weak crypto settings, world-writable sensitive files.
- Each finding cites the exact file and line/offset as evidence.
- **Done when:** a vulnerable test image yields its planted hygiene issues, each with evidence; a clean image yields few or none.
- **Learning checkpoint:** why these simple checks often matter more in practice than CVEs.

### Phase 8: LLM triage writer (2–3 days)
- For each kept finding, an LLM (via **LiteLLM**: local Ollama for dev, a hosted model for quality) writes a short triage note: what it is, the **evidence from the tools** (symbol, call path, file), why it was kept or downgraded, and a suggested action.
- **Grounding is mandatory.** Structured outputs (Pydantic), validated. The model may only reference CVEs and evidence the pipeline produced — add a test that it never invents a CVE id, and that firmware strings (attacker-controllable) are wrapped as data, not instructions. (This is where your log-firewall experience shows, but keep it light; that project owns the research.)
- **Done when:** a report renders with grounded notes; the hallucination/injection test passes.
- **Learning checkpoint:** why grounding and citations matter for a security report; what a wrong auto-triage costs.

### Phase 9: Console + release diff (2–3 days)
- React console: image list, finding list with severity and confidence, drill-down to evidence, and a **release-to-release diff** (what a new firmware version fixed, introduced, or left open).
- FastAPI endpoints for all of it; OpenAPI docs.
- **Done when:** a 3-minute demo from `make demo` runs an image end to end and shows a diff between two OpenWrt versions.

### Phase 10: n8n integration (2 days)
- Three workflows, exported as JSON (no credentials) into `n8n/`:
  1. **Intake:** a watcher on a vendor/OpenWrt release page (schedule + HTTP) and a webhook for manual submit, both calling the Phase 1 API.
  2. **Review:** when a finding needs a human, n8n sends a review card (email/Telegram/Slack) with the evidence and an approve/dismiss link back to the API.
  3. **Release watch:** on a new release, run the diff and alert if a new high-confidence issue appears or a known one is fixed.
- Self-hosted n8n in Compose (queue mode optional). Document setup.
- **Done when:** a new release on the watched page triggers a run with no manual step, and a finding produces a review card you can act on.
- **Learning checkpoint:** what n8n adds over a cron script; where human-in-the-loop belongs.

### Phase 11: Deploy, docs, polish (2 days)
- Docker Compose for the whole stack; one documented command to a working demo with a seeded image.
- README: a GIF of an image going in and a triage report coming out, the architecture diagram, the numbers table, the prior-art comparison, "run in 5 commands", and links to ADRs.
- Blog post: *"Why your firmware scanner cries wolf, and how reachability analysis quiets it."*
- Optional stretch: emulate one simple image (QEMU) to confirm a service is really exposed at runtime.

**Total estimate:** about 5–6 weeks at 2–3 hours a day. At the pace you built PRism and log-firewall, roughly 1.5–2 weeks of focused work. No GPU required at any point — this is CPU and tooling, so it can run while your GPU is busy.

---

## 5. Resume bullet template (measured values only)

**FirmSift — Firmware supply-chain security pipeline** | *Python, unblob, Ghidra, CycloneDX/SBOM, OSV/NVD, LiteLLM, FastAPI, n8n, Docker*
- Built an end-to-end pipeline that unpacks a firmware image, generates a CycloneDX SBOM, matches CVEs, then applies **binary reachability analysis** (Ghidra) to drop vulnerabilities whose code is absent or unreachable; on **[N]** OpenWrt images it cut CVE false positives by **[X]%** while keeping **[Y]%** of vulnerabilities a later release actually fixed.
- Added config-hygiene checks (default credentials, exposed services, hard-coded keys), an evidence-grounded LLM triage report, and a **release-watch loop in n8n** that diffs new firmware versions and alerts on new or fixed issues, with a React console for analyst review.

---

## 6. Interview questions you must be able to answer

1. Why do SBOM/CVE scanners produce so many false positives?
2. What does "reachable" mean for a vulnerability, and how did you approximate it in a stripped binary?
3. Where does your reachability analysis fail, and how do you avoid false confidence?
4. How did you get real ground truth without hand-labelling? (Version diffing.)
5. CPE vs PURL; how do CVE version ranges work?
6. What does Ghidra headless give you, and what does stripping take away?
7. Why unpack firmware in a sandbox? What is the threat from the image itself?
8. How do you stop the LLM from inventing a CVE or being steered by strings inside the firmware?
9. Precision vs recall for a security analyst: which error is worse here and why?
10. How would you scale this to monitor 500 devices' firmware releases?

---

## 7. Instructions for Claude Code (paste into `CLAUDE.md`)

- One phase per session, starting in plan mode. Wait for approval before writing code.
- **Firmware images are untrusted input.** Unpack and analyse only inside the sandbox (no network, resource limits, read-only input). Never execute anything from an extracted image. Never run an interpreter or build tool from inside an extracted tree; pass paths as arguments.
- The repo lives in WSL Ubuntu. Downloaded firmware images live in `~/firmsift-data/` (WSL ext4, outside the repo); extracted trees live only in Docker named volumes. Neither ever goes on a Windows drive.
- Every external tool runs from a pinned container image (see "Environment decisions" in section 1); do not install firmware tools on the host.
- Memory ceiling is 6 GB for WSL + Docker together: one Ghidra job at a time with an explicit `-Xmx`, optional services behind Compose profiles, and never Ollama and Ghidra at once.
- **Legality:** use only publicly and freely distributed firmware. Store image URLs and hashes in `eval/corpus/`, never the images themselves, and never redistribute them. Record the source of every image.
- **No fabricated metrics.** Every number in README/eval comes from a committed script that was run, with the corpus (URLs+hashes), tool versions and commit recorded.
- Pin current stable versions of unblob, Ghidra, Syft, etc. at build time; check their current docs rather than relying on memory.
- Secrets in `.env` (git-ignored); `.env.example` maintained. n8n workflow exports contain no credentials.
- The LLM triage writer may only cite evidence the pipeline produced; validate every output and never let firmware strings act as instructions.
- After each phase, write a 10-line plain-English summary into `docs/learning-log.md` plus 5 quiz questions for Manit.
```
