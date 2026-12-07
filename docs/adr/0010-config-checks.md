# ADR 0010: Configuration and hygiene checks

- Status: accepted
- Date: 2026-12-07 (Phase 7)
- Code: `firmsift/config_checks/`, `firmsift/store/findings.py`, `eval/hygiene.py`
- Results: [eval/reports/hygiene.md](../../eval/reports/hygiene.md) (`make eval`); hand-check: [docs/hygiene.md](../hygiene.md)

## Context
Phases 3–6 are about CVEs in versioned components. But on real devices, the issues that get an attacker in are often not CVEs: a default or weak password, telnet on by default, a private key baked into every unit, UPnP opening ports, a world-writable init script. PLAN.md Phase 7 asks for rules over the extracted filesystem, each finding citing the exact file and line, and sets the bar: a vulnerable test image yields its planted hygiene issues with evidence, and a clean image yields few or none.

IoTGoat v1.0 is the vulnerable image; the six OpenWrt Archer C7 v2 releases are the clean control (same corpus as Phase 6).

## Decisions

| Decision | Reason |
|---|---|
| **A sandboxed scanner emits evidence; host-side rules turn it into findings.** `config_checks/scan.py` runs in the pinned unblob image with the job volume mounted read-only, `python3 -I`, no network, 512 MB, 32 pids — the same isolation as the identify scanner (ADR 0005). It reads passwd/shadow, `etc/config/*` (UCI), `etc/init.d` + `etc/rc.d` + `inittab`, `opkg.conf`/apk, key files and SQLite databases, and emits JSON validated by `HygieneOutput`. `config_checks/rules.py` is pure: evidence + inventory + components → `ConfigFinding`. | Firmware is untrusted, so parsing runs in the sandbox; the rules are pure so they are unit-testable without Docker. |
| **Secrets never leave the sandbox in the clear.** A shadow password is reported as a *state* (`empty`, `locked`, `md5crypt`, `sha256crypt`, `sha512crypt`, `des`, …), never the hash. A private key is a type plus a SHA-256 of its bytes. A secret-named UCI value is a length and a type. The one thing tested against a wordlist is tested **inside the sandbox**, and only the list name and line number come out. | A security tool must not become the thing that copies a device's secrets into a database or a report. |
| **Weak-password testing uses a pinned wordlist, in the sandbox.** `pwhash.py` reimplements MD5-crypt and SHA-256/512-crypt on `hashlib` (the sandbox Python has no `crypt`), verified against `openssl passwd` and glibc `crypt(3)` vectors. `make refdata` fetches SecLists' `Passwords/Malware/mirai-botnet.txt` at tag `2024.3` (commit `8cdbce8…`, SHA-256 pinned) into `refdata/wordlists/`; a committed `defaults.txt` adds common vendor defaults. Both are bind-mounted read-only. | The IoTGoat wiki says one planted account's password is in the Mirai list; testing it is the honest way to show a weak-credential finding. The hash never leaves the sandbox, and the password never appears. |
| **Findings have a fixed severity, a confidence, a subject and cited evidence** (`rules_version` 1). The rules: `cred.empty_password`, `cred.hardcoded_hash` (high on a wordlist hit; MD5/DES called weak), `cred.extra_uid0`, `cred.backup_file`; `svc.bind_shell`, `svc.telnet`, `svc.upnp`, `svc.ssh_root_password`, `svc.http_admin`; `crypto.wifi_open`, `crypto.pkg_signature_off`; `key.private_key`, `key.authorized_keys`; `secret.config_value`; `perm.world_writable`; `data.database`. | Each maps to a concrete, citable fact in a file. Severity is fixed so "high" means the same thing across images. |
| **The enabled-service inventory is summary data, not findings.** Every `rc.d`-enabled service, its program and whether a package owns it, goes in `summary.config`. | A clean image has ~20 enabled services; turning each into an info finding would bury the real ones. |
| **A new job status `checking`** runs after `filtering`; `config_findings` stores one row per (rule, subject). The worker never fails a job on a checks error (a warning, like the other post-unpack stages). `worker.recheck` re-runs on a kept volume; `firmsift hygiene` / `make hygiene` and `GET /jobs/{id}/findings` expose it. | Consistent with the filter stage (ADR 0008); the checks are advisory, never fatal. |
| **Evaluation on the Phase 6 corpus.** `eval/hygiene.py` runs the checks on all seven images, writes `eval/reports/hygiene/<label>.json`, and renders `eval/reports/hygiene.md` deterministically. `eval/groundtruth/iotgoat-hygiene-planted.csv` maps each IoTGoat wiki statement (with page and date) to the rule that should fire. | Same standard as Phase 6: every number comes from a committed script that was run; planted truth is cited to the wiki. |

## What these checks cannot see
- **A packaged, compiled backdoor.** IoTGoat's port-5515 backdoor is a binary, `/usr/bin/shellback`, shipped inside an opkg package (`shellback 0.1-1`). Static config rules see a normal enabled service whose program a package owns; nothing in the filesystem marks it malicious. Finding it needs binary analysis (does it `bind`/`listen` and `exec` a shell?), which is Phase 4/8 territory. It is recorded as a **known miss** in the planted truth, not hidden.
- **Web-application flaws.** The LuCI command-injection page, stored XSS, and missing CSRF/anti-framing headers are in Lua controllers and views; judging them needs application analysis, not file rules. They are listed out of scope.
- **Runtime-only issues.** "Logging not enabled" and the OTA update design are not visible in a static filesystem.
- **`svc.unpackaged_boot` was dropped.** An earlier rule flagged a boot service whose program no package owns. opkg `.list` ownership is incomplete for base binaries (e.g. `logread`), so it fired on clean OpenWrt. Package ownership is kept as inventory metadata instead of a finding.

## Deviations from the approved plan
- **The scanner walks each rootfs for keys and databases itself**, instead of taking host-passed path hints. Correlating host inventory paths to the sandbox's rootfs was fragile; a bounded self-contained walk (fixed subdirectories, size caps) is simpler and matches the identify scanner.
- **`crypt.py` was renamed `pwhash.py`** to avoid shadowing the standard-library `crypt` module on Python 3.12.
- **Secret-named UCI options with a path value** (e.g. `option key /etc/uhttpd.key`) are shown, not masked: they are references, not secrets. Only inline literal values are masked.

## Consequences
- IoTGoat yields 11 findings covering 6 of its 6 statically detectable planted issues; the seventh (the backdoor) is a documented known miss.
- The six OpenWrt releases yield 2–3 findings each — the empty-root-password first-boot default, root SSH password auth, and plain-HTTP admin — each hand-checked in docs/hygiene.md.
- These checks are advisory and un-ranked against CVEs for now; Phase 8's triage writer will fold both into one report.
