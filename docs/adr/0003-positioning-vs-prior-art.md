# ADR 0003: Positioning against prior art (the prior-art review gate)

- Status: accepted
- Date: 2026-12-05
- Evidence: [`docs/prior-art.md`](../prior-art.md)

## Context
The plan's the prior-art review gate said: if an existing tool already ships reachability filtering with a published reduction number, stop and decide before building. The gate found two things:

- **VPChecker** (ACSAC 2025, open source) does function-level CVE reachability for C/C++ userspace. It reports 28% fewer binaries per CVE and 30% fewer CVEs per binary on 24k Debian x86-64 binaries.
- **EMBA's S26/S118** tag kernel and BusyBox CVEs as "verified" using CVE-description heuristics. They drop nothing and publish no reduction number.

Hands-on runs also showed that on OpenWrt firmware the common scanners **under-report**, because component identification fails:

| Scanner | CVEs reported |
|---|---|
| Grype | 17, all BusyBox |
| Trivy | 0 |
| cve-bin-tool 3.4 | 0 |

Two options were considered:
- **(a)** Reposition FirmSift as reachability for firmware.
- **(b)** Turn the project into a benchmark of existing tools.

## Decision
**(a) Reposition and continue** (user decision, 2026-12-05). FirmSift's claim is narrowed to VPChecker-style reachability on **firmware**:

1. Stripped MIPS/ARM binaries, analysed with Ghidra 12.2 headless.
2. CVEs in executables, including multi-call binaries, as well as libraries.
3. Correct identification of embedded components (OpenWrt→upstream versions, curated CPEs), with a confidence per component.
4. **Recall measured against version-diff ground truth.** VPChecker measures call-graph precision, not missed vulnerabilities.

Option (b) is absorbed as evaluation baselines in evaluation:
- Syft→Grype as shipped.
- FirmSift's correct identification without the filter.
- EMBA-style description heuristics.
- FirmSift's filter.

## Design rules adopted from the prior art
- **Indirect calls.** Ghidra doesn't resolve indirect-call targets, and VPChecker notes this makes it mark address-taken functions as "uncalled". FirmSift records the address-taken functions per binary and treats each indirect call site as able to reach all of them.
- **Safety default.** A function whose reachability can't be decided counts as reachable. The filter only downgrades what it can positively show is absent or unreachable.
- **CVE→function.** Use the functions touched by linked fix commits; fall back to the description. CVEs with neither are never filtered, and every bucket is counted in the evaluation.

## Consequences
- The README and resume bullet cite VPChecker and claim only the firmware-specific contribution, plus the recall measurement.
- identification gains an explicit identification-accuracy goal, because without it there is no meaningful noise to filter.
- Any reduction figure FirmSift publishes is compared with VPChecker's 28%/30%, with the corpus difference (Debian x86-64 vs OpenWrt MIPS) stated next to it.
