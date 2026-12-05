# Learning log

## Phase 0: prior art, legality, scaffold (2026-12-05)

**Summary in plain English**
1. A firmware scanner works in two steps: identify each component and its version, then look up CVEs for that version.
2. False positives happen when a CVE matches the version but the vulnerable code wasn't compiled in or can never run. False negatives happen when identification fails.
3. On a real OpenWrt image, Grype found 17 CVEs (all BusyBox), and Trivy and cve-bin-tool found none. The tools missed dnsmasq, Dropbear and the kernel because they built the wrong CPE names.
4. So the first problem for firmware is *identification*. The noise the plan worries about only appears once identification is correct.
5. A CPE names a product in NVD's vocabulary (`vendor:product:version`). A PURL names a package in an ecosystem. OpenWrt packages fit neither cleanly.
6. "Reachable" means some path in the program's call graph leads from an entry point (`main`, an exported function) to the vulnerable function.
7. VPChecker (ACSAC 2025) showed reachability removes about 30% of CVE reports on Debian, but only for x86-64 shared libraries with debug symbols where available.
8. EMBA already tags kernel and BusyBox CVEs as "verified" by matching words in the CVE description. It's a useful heuristic, but it drops nothing.
9. FirmSift's contribution is reachability on stripped MIPS/ARM firmware, plus measuring how many real vulnerabilities the filter would wrongly drop (recall).
10. Firmware is hostile input: unpack it in a sandbox, never run it, record its source and hash, and never redistribute it.

**Quiz for Manit**
1. Grype reported 17 CVEs on the OpenWrt image, while NVD lists more for the components it contains. Was that a false-positive or a false-negative problem, and what caused it?
2. Why is `cpe:2.3:a:thekelleys:dnsmasq:2.80-16.3` a bad CPE, and what should it be?
3. Ghidra doesn't resolve indirect-call targets. Why does that make a naive reachability filter *dangerous* rather than merely imprecise?
4. What does EMBA's S118 BusyBox verifier check, and give one way it could be wrong in each direction.
5. Why does VPChecker's 30% figure not tell you whether the filtered CVEs were truly harmless, and how will FirmSift measure that instead?
