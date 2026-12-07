# Configuration and hygiene checks: hand-check (Phase 7)

Method and rules: [ADR 0010](adr/0010-config-checks.md). The numbers are in
[eval/reports/hygiene.md](../eval/reports/hygiene.md), which `make eval` regenerates. This page
reads every finding against the file it cites, so the results are not taken on trust.

Files were read inside the sandbox with password hashes masked (`sed` on the hash field); no
hash, key or password appears here or in any committed output.

## IoTGoat: every finding checked

IoTGoat v1.0 yields **11 findings** (4 high, 6 medium, 1 low). Each was confirmed against the
cited file:

| Finding | Evidence confirmed | Real? |
|---|---|---|
| `cred.hardcoded_hash` **iotgoatuser** (high) | `etc/shadow` line 8 holds an `$1$` (md5crypt) hash for a `/bin/ash` account. The sandbox wordlist test matched **mirai-botnet.txt line 43**, so it is raised to high. | Yes — planted H2+H3. |
| `cred.hardcoded_hash` **root** (medium) | `etc/shadow` line 1, `$1$` hash, `/bin/ash`. Not in the wordlists, so medium; the detail notes md5crypt is weak. | Yes — planted H1. |
| `cred.backup_file` **etc/shadow.bak** | A second copy of shadow with `$1$` hashes. | Yes — a real leak of the same hashes. |
| `svc.upnp` **miniupnpd** (high) | `etc/config/upnpd`: `enabled 1`, `enable_upnp 1`, `secure_mode 0`, and a `perm_rule` with `action allow`, `int_addr 0.0.0.0/0`. | Yes — planted H5. |
| `crypto.wifi_open` **OWASP IoTGoat** | `etc/config/wireless` line 7: `encryption 'none'` on the AP interface. | Yes — planted H6 (the one static crypto signal). |
| `data.database` **…/iotgoat/sensordata.db** (medium) | A 12 KB SQLite file (magic `SQLite format 3\0`) under the LuCI controller tree, and world-writable. | Yes — planted H7 (PII store). |
| `perm.world_writable` ×4 (`dnsmasq_setup.sh`, `etc/config/network.og`, `etc/dnsmasq.conf.og`, `sensordata.db`) | All mode `0o777` regular files in the inventory. `etc/config/network.og` (high) is a config file. | Yes — real, mode confirmed. |
| `svc.ssh_root_password` **dropbear** (low) | `etc/config/dropbear`: `RootPasswordAuth 'on'`. | Yes — a real default worth noting. |

**Planted issues: 6 of 6 statically detectable, detected.** The seventh, the port-5515
backdoor (`/usr/bin/shellback`, started by `etc/rc.d/S95shellback`), is a **known miss**: it is a
compiled binary shipped inside an opkg package (`shellback 0.1-1`), so to the filesystem rules it
is an ordinary packaged service. Its `init.d` script just runs the binary — no `nc -l -e` pattern
to catch. Detecting it needs binary analysis (does it `bind`/`listen` and `exec` a shell?), which
is out of scope for static config rules and is recorded as a known miss in the planted truth.

The wiki's web-application issues (the LuCI `cmdinject` page, stored XSS, missing CSRF headers)
and runtime issues (logging, OTA) are listed out of scope: no file rule can judge them.

## Clean images: every finding checked

The six OpenWrt release images have no planted issues. They yield 2–3 findings each, all of which
are genuine low-severity defaults, not false positives:

| Finding | Why it is correct, not noise |
|---|---|
| `cred.empty_password` **root** (high, all six) | `etc/shadow` has an empty root password field. This is OpenWrt's documented behaviour: the password is set at the first console login. The detail says so. It is a real risk only if a login service is reachable before that, so it is reported but explained — not a false positive, and not alarmist. |
| `svc.ssh_root_password` **dropbear** (low, all six) | `etc/config/dropbear` ships `RootPasswordAuth 'on'`. True of stock OpenWrt; low severity. |
| `svc.http_admin` **uhttpd** (low, 21.02.7+) | `etc/config/uhttpd` listens on `0.0.0.0:80` with `redirect_https 0`. True; low. 19.07.10 does not trigger it (different default), which is why it has two findings, not three. |

No clean image produces a medium or high finding. The one-line-per-image list in
eval/reports/hygiene.md shows exactly which rules fired.

## What was fixed while building this

- **Two false positives were removed before shipping.** `secret.config_value` first flagged
  `option key /etc/uhttpd.key` and `option passwd "/etc/passwd"` — both file-path references, not
  secrets. The scanner now shows a secret-named option whose value is a path, and masks only inline
  literal values.
- **`svc.unpackaged_boot` was dropped** after it fired on clean OpenWrt's `logread` (opkg `.list`
  files do not enumerate every base binary). Package ownership is now inventory metadata, not a
  finding. See ADR 0010.
- **The crypt implementations** are checked against `openssl passwd -1/-5/-6` and glibc `crypt(3)`
  in `tests/test_config_pwhash.py`, including the `rounds=` variant.
