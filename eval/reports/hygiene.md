# Configuration and hygiene checks: results (Phase 7)

Method and rules: [ADR 0010](../../docs/adr/0010-config-checks.md). Hand-check and limits: [docs/hygiene.md](../../docs/hygiene.md). Regenerate with `make eval` (or `uv run python eval/hygiene.py`).

- FirmSift commit: `e05a7cc14c9c884bcd7a98841ce4605474216238`
- Rules version: 1
- Password wordlists: defaults.txt, mirai-botnet.txt
- Command: `uv run python eval/hygiene.py`

## Findings per image

| Image | High | Medium | Low | Info | Total |
|---|--:|--:|--:|--:|--:|
| openwrt-19.07.10-archer-c7-v2 | 1 | 0 | 1 | 0 | 2 |
| openwrt-21.02.7-archer-c7-v2 | 1 | 0 | 2 | 0 | 3 |
| openwrt-22.03.7-archer-c7-v2 | 1 | 0 | 2 | 0 | 3 |
| openwrt-23.05.6-archer-c7-v2 | 1 | 0 | 2 | 0 | 3 |
| openwrt-24.10.8-archer-c7-v2 | 1 | 0 | 2 | 0 | 3 |
| openwrt-25.12.6-archer-c7-v2 | 1 | 0 | 2 | 0 | 3 |
| iotgoat-v1.0-rpi2 | 4 | 6 | 1 | 0 | 11 |

## Findings by rule

| Rule | 19.07.10 | 21.02.7 | 22.03.7 | 23.05.6 | 24.10.8 | 25.12.6 | iotgoat-v1.0-rpi2 |
|---|--:|--:|--:|--:|--:|--:|--:|
| `cred.backup_file` | · | · | · | · | · | · | 1 |
| `cred.empty_password` | 1 | 1 | 1 | 1 | 1 | 1 | · |
| `cred.hardcoded_hash` | · | · | · | · | · | · | 2 |
| `crypto.wifi_open` | · | · | · | · | · | · | 1 |
| `data.database` | · | · | · | · | · | · | 1 |
| `perm.world_writable` | · | · | · | · | · | · | 4 |
| `svc.http_admin` | · | 1 | 1 | 1 | 1 | 1 | · |
| `svc.ssh_root_password` | 1 | 1 | 1 | 1 | 1 | 1 | 1 |
| `svc.upnp` | · | · | · | · | · | · | 1 |

## Planted issues (IoTGoat): 6/6 detected

IoTGoat v1.0's documented issues, from the OWASP IoTGoat wiki, each mapped to the rule that should fire. Issues that only a web/app or protocol check could find are listed as out of scope; the backdoor is a known miss (a packaged compiled binary that static config rules cannot flag).

| ID | Category | Planted issue | Outcome | Evidence / note |
|---|---|---|---|---|
| H1 | I1 | Hard-coded root account with a password compiled into the image | **detected** | cred.hardcoded_hash root (etc/shadow) |
| H2 | I1 | Hard-coded iotgoatuser account with a password compiled into the image | **detected** | cred.hardcoded_hash iotgoatuser (etc/shadow) |
| H3 | I1 | iotgoatuser password is a known default (Mirai list) | **detected** | A password hash for iotgoatuser is compiled into the image, so every device runs the same one (md5crypt). The password is in a known list: mirai-botnet.txt line 43. |
| H4 | I3 | Persistent backdoor daemon started at boot | known miss | shellback is a packaged compiled binary; static config rules cannot flag it (needs binary analysis) |
| H5 | I2 | Vulnerable MiniUPnP configuration allowing unauthorized config changes | **detected** | svc.upnp miniupnpd (etc/config/upnpd) |
| H6 | I7 | Improperly configured encryption settings | **detected** | crypto.wifi_open OWASP IoTGoat (etc/config/wireless) |
| H7 | I6 | PII captured and stored insecurely | **detected** | data.database usr/lib/lua/luci/controller/iotgoat/sensordata.db (usr/lib/lua/luci/controller/iotgoat/sensordata.db) |
| X1 | I3 | Secret developer diagnostics page running commands as root (cmdinject) | out of scope | a LuCI Lua controller; needs web/app analysis |
| X2 | I3 | Stored XSS in firewall/forward/wireless names | out of scope | web application flaw |
| X3 | I9 | Missing anti-framing and CSRF protection | out of scope | web application flaw |
| X4 | I8 | Logging/monitoring/auditing not enabled | out of scope | not visible to static file rules |
| X5 | I4 | Insecure over-the-air firmware update system | out of scope | needs the update protocol |

## Clean images

The 6 OpenWrt release images (no planted issues) yield at most 3 findings each, all low or the expected OpenWrt defaults (an empty root password set at first login, root SSH password auth, plain-HTTP admin). Each is hand-checked in docs/hygiene.md.

- openwrt-19.07.10-archer-c7-v2: 2 (cred.empty_password, svc.ssh_root_password)
- openwrt-21.02.7-archer-c7-v2: 3 (cred.empty_password, svc.http_admin, svc.ssh_root_password)
- openwrt-22.03.7-archer-c7-v2: 3 (cred.empty_password, svc.http_admin, svc.ssh_root_password)
- openwrt-23.05.6-archer-c7-v2: 3 (cred.empty_password, svc.http_admin, svc.ssh_root_password)
- openwrt-24.10.8-archer-c7-v2: 3 (cred.empty_password, svc.http_admin, svc.ssh_root_password)
- openwrt-25.12.6-archer-c7-v2: 3 (cred.empty_password, svc.http_admin, svc.ssh_root_password)
