# Your firmware scanner cries wolf. Here's how to quiet it without missing the wolf.

Point a conventional CVE scanner at a router firmware image and it will hand you a few thousand
findings. Almost none of them are real. The scanner read a version number — "this image ships Linux
4.14", "this is BusyBox 1.30.1" — looked up every CVE ever filed against that version, and printed
the lot. On one OpenWrt image we tested, that version-match dump was **5,586 CVEs**. An analyst
cannot act on 5,586 findings, so in practice they act on none.

The reason the list is wrong is that a firmware image is not the upstream project. OpenWrt builds a
kernel with its own `.config`: most drivers and subsystems are simply not compiled in. BusyBox is one
binary with a hand-picked set of applets; the rest of its code isn't there. So the honest question
for each CVE isn't "does this version have the bug?" — it's **"did the vulnerable code actually ship
in this image, and can you reach it?"** That question is harder, because firmware binaries are
stripped and cross-compiled for MIPS or ARM, so you can't just grep for a function name. FirmSift is
an attempt to answer it anyway, and to measure what the answer costs you in missed bugs.

## The idea, and the prior art

The idea — keep a CVE only if the vulnerable function is present and reachable — isn't new.
[VPChecker](https://github.com/harshvp1621/VPChecker) (ACSAC 2025) showed that function-level
reachability cuts CVE reports by about 28–30% for Debian **x86-64** binaries, where you have symbols
to work with. FirmSift asks whether the same idea survives the move to **stripped, cross-architecture
firmware**, and — the part most tools skip — it measures the **recall cost**: of the vulnerabilities
that were genuinely in the image and that a later release actually fixed, how many does the filter
throw away?

To measure that honestly you need ground truth, and firmware rarely comes with any. The trick is to
use OpenWrt's own history as the oracle. Take six releases of one device (the TP-Link Archer C7 v2,
from 19.07.10 to 25.12.6). For each release, the next one's `kernel-debug` build tells you — from the
compile units that actually went into the shipped `vmlinux` and modules — which source files were
really built in. A CVE whose code was built in, whose version is affected, and which a later release
fixed, is a **true positive the filter must keep**. A CVE the build artefacts show was never compiled
in is a **false positive the filter may drop**. No guessing, no hand-labelling by us.

## How it's built

FirmSift is a pipeline of sandboxed stages, each one a container with no network, read-only input and
hard resource limits — because firmware is untrusted and some of it is actively malicious.

1. **Unpack** with [unblob](https://unblob.org), nested archives and all.
2. **Identify** components and versions and emit a validated CycloneDX SBOM. On ten hand-checked
   components this scores 10/10, where Syft scores 1/10 — Syft doesn't know what OpenWrt's packaging
   calls things.
3. **Match CVEs** against a local, hash-verified NVD snapshot. This is the 5,586-CVE flood. Every
   match records how strong its version evidence is; an unknown version is "needs review", never
   "affected".
4. **Analyse the binaries** with Ghidra 12.2 headless: imports, functions, call graphs, reachability
   — cached by file hash. Most OpenWrt userland is MIPS16e, which has to be seeded explicitly.
5. **Filter.** This is the core. A CVE is downgraded only when *every* file or function its fix
   touched is shown to be outside this image — not compiled into the kernel (rebuilt from OpenWrt's
   published config and Makefiles, then checked against the image's own exported symbols), not linked
   into any shipped binary, or not present as a BusyBox applet. Anything uncertain is **kept**.

On top of the CVE path there are configuration and hygiene checks (default credentials, shipped
private keys, weak crypto — each finding citing a file and line), an evidence-grounded triage writer,
a React console, and a release-to-release diff. n8n workflows wire it into an event loop: watch a
release page, submit new images automatically, and hand an analyst the findings that still need a
human.

## The numbers

Across the six images (every number produced by a committed script you can re-run with `make eval`):

- **Recall: 2,049 / 2,049 — 100%** of the real, later-fixed vulnerabilities whose code shipped were
  kept (95% Wilson interval 99.8–100%). The filter dropped none of them.
- **False positives removed: 9,486 / 14,351 — 66.1%** of the version-matched CVEs whose code was not
  in the image.
- **Findings per image: 3,711 → 1,993 on average**, 46.3% fewer.

For contrast, Syft → Grype reports 51 CVEs in total and catches just 31 of the 2,049 real ones — it
trades the false positives away by missing almost everything. An EMBA-style description heuristic
verifies 107. FirmSift keeps all 2,049 *and* removes two thirds of the noise.

A worked example makes it concrete. Upgrading the Archer C7 from OpenWrt **19.07.10 to 24.10.8**,
FirmSift's diff reports **3,479 CVEs fixed, 491 introduced, 438 still open** — the upgrade clears
thousands of stale kernel CVEs while a handful of newer ones appear. That's a security answer an
analyst can actually use.

## Where the cut comes from, and where it doesn't

Almost all of the downgrades are **kernel** CVEs, and that's the honest headline: config-based kernel
filtering is established prior art. FirmSift's contribution there is doing it from OpenWrt's *published*
build files and then cross-checking against the image's real exported symbols — agreement with the
shipped kernel's own export names is 99.1–99.8% per image.

**Userland is the hard, unsolved part.** A stripped binary doesn't name the functions a CVE's fix
touched, so most userland CVEs stay *undecided* — kept, not dropped. That's the right call for safety
(an undecided CVE is a CVE you still look at), but it means the userland reduction is modest, and the
VPChecker-style per-binary reachability cut is not what's doing the work here. Saying so is the point:
a reachability filter that quietly dropped the undecidable cases would look better on the slide and be
worse in reality.

The hand-check found exactly two unsafe BusyBox verdicts along the way; both are fixed and pinned by
tests. There's a known shared blind spot for the out-of-tree `ath10k-ct` driver, documented in the
evaluation notes. And nothing here is "AI finds bugs": the triage writer may only cite evidence the
pipeline produced, firmware strings are treated as data and never as instructions, and a model that
invents a CVE is rejected in favour of the deterministic template — because a wrong auto-triage is
worse than none.

## The takeaway

A version-match CVE list is a measure of how old your dependencies are, not of your attack surface.
Reachability analysis turns it into something closer to the second — and on firmware, even without
symbols, you can remove two thirds of the false positives while keeping every real bug a later release
went on to fix, as long as you're disciplined about keeping the cases you can't decide. The code, the
corpus (as URLs and hashes, never the images), and every script behind these numbers are in the repo.

*Method and limits: [evaluation](evaluation.md), [reachability](reachability.md),
[positioning](adr/0003-positioning-vs-prior-art.md). Reproduce: `make eval`.*
