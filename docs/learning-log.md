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

## Phase 1: intake and sandboxed unpacking (2026-12-05)

**Summary in plain English**
1. A firmware image is a container of containers. This one is a TP-Link header, then an LZMA-compressed kernel (containing a small embedded ELF and an empty cpio initramfs), then a squashfs root filesystem. Each layer has to be recognised and opened before the next one is visible, so unpacking is recursive.
2. unblob finds known formats by their magic bytes ("chunks"), carves them out, extracts them, and repeats on whatever came out. Bytes it can't explain are reported as unknown chunks instead of being guessed at.
3. Unpacking means running parsers on attacker-controlled bytes. A crafted image could exploit an extractor, exhaust memory or disk, or try to phone home. So unblob runs in a container with no network, no capabilities, a read-only root, a non-root user, and memory, CPU, PID, file-size and time limits.
4. The image goes in read-only, and the extracted tree only ever lands in a per-job Docker volume. Nothing from the tree is executed. Even the file walker runs inside the same sandbox, and it never follows symlinks.
5. unblob exits 0 even on random bytes. So "it worked" means "a root filesystem was found": a folder containing `etc`, `bin`/`sbin` and `lib`/`usr`. Otherwise the job fails with `no_rootfs` and a message saying what unblob did find.
6. The API only streams and hashes what it receives. A URL submission must use https, come from an allowlisted host, and match its SHA-256, because a URL field otherwise lets a caller make the server fetch anything (SSRF).
7. Postgres doubles as the job queue: `FOR UPDATE SKIP LOCKED` lets a worker claim a job without two workers ever taking the same one.
8. The walker sorts files into binaries, libraries, kernel modules, scripts, configs, certs/keys and symlinks by reading their first bytes (ELF header, `#!`, `-----BEGIN`). The file name alone isn't trusted.
9. On OpenWrt 19.07.10, all 42 binaries are big-endian MIPS, linked against musl (`/lib/ld-musl-mips-sf.so.1`), and stripped down to having no section headers at all (the 66 kernel modules do keep their symbol tables). That is what Phase 4 has to work with.
10. The inventory matches Phase 0's independent count exactly (864 files, 143 ELF). The no-network test also runs a control with a network, so it can't pass by accident.

**Quiz for Manit**
1. unblob returned exit code 0 for 64 KB of random bytes. What does FirmSift use to decide that the job failed, and why is that a better signal?
2. Name three different things a malicious firmware image could try to do to the machine that unpacks it, and the sandbox flag that stops each one.
3. Why does the walker use `lstat` and `O_NOFOLLOW`, and what could go wrong with `os.walk(followlinks=True)` on an extracted tree containing `tmp/escape -> /etc/passwd`?
4. The URL intake uses a host allowlist rather than "block private IP addresses". What attack defeats the IP-blocking approach?
5. The sample's peak memory dropped from 585 MB (Phase 0) to 190 MB (Phase 1) on the same image. What changed, and why does it matter on this machine?
