"""Rules that turn hygiene evidence into findings (Phase 7, ADR 0010).

Every function here is pure: it takes the sandbox scanner's validated output
(:class:`firmsift.schemas.HygieneOutput`), the job's file inventory and the identified
components, and returns :class:`firmsift.schemas.ConfigFinding` objects. No file is read and
no secret is handled here; the scanner already reduced hashes, keys and secret values to
classifications and digests.

A finding cites the file and line (or offset) that supports it. Severities are fixed and
documented in ADR 0010. ``RULES_VERSION`` is bumped when a change can change a finding.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Any

from firmsift.schemas import (
    Component,
    ConfigFinding,
    FindingEvidence,
    HygieneOutput,
    InitService,
    JobFile,
    RootfsHygiene,
    Severity,
    UciConfig,
    UciSection,
)

RULES_VERSION = "1"

# Shells that mean "this account can log in to a shell".
LOGIN_SHELLS_EXCLUDED = frozenset(
    {"", "/bin/false", "/bin/nologin", "/usr/sbin/nologin", "/sbin/nologin", "/dev/null"}
)
# A world-writable file at one of these is treated as high severity.
SENSITIVE_WW_PREFIXES = (
    "etc/config",
    "etc/init.d",
    "etc/rc.d",
    "etc/passwd",
    "etc/shadow",
    "etc/dropbear",
    "etc/ssh",
    "bin/",
    "sbin/",
    "usr/bin/",
    "usr/sbin/",
)
WEAK_HASH = frozenset({"md5crypt", "des"})


def _login_shell(shell: str) -> bool:
    return shell not in LOGIN_SHELLS_EXCLUDED


def _find_config(root: RootfsHygiene, basename: str) -> UciConfig | None:
    want = "etc/config/" + basename
    for cfg in root.configs:
        if cfg.path.endswith(want):
            return cfg
    return None


def _option(section: UciSection, name: str) -> str | None:
    for opt in section.options:
        if opt.name == name and opt.value is not None:
            return opt.value
    return None


def _ev(path: str, line: int | None, excerpt: str) -> FindingEvidence:
    return FindingEvidence(path=path, line=line, excerpt=excerpt)


def _f(
    rule: str,
    subject: str,
    sev: Severity,
    conf: str,
    title: str,
    detail: str,
    evidence: list[FindingEvidence],
) -> ConfigFinding:
    return ConfigFinding(
        rule_id=rule,
        subject=subject,
        severity=sev,
        confidence=conf,  # type: ignore[arg-type]
        title=title,
        detail=detail,
        evidence=evidence,
        rules_version=RULES_VERSION,
    )


# --- credentials ----------------------------------------------------------------------


def credential_findings(root: RootfsHygiene, is_openwrt: bool) -> list[ConfigFinding]:
    out: list[ConfigFinding] = []
    for acc in root.accounts:
        if not _login_shell(acc.shell):
            continue
        ev = [_ev(acc.path, acc.line, f"{acc.user}: shell {acc.shell}, password {acc.hash_state}")]
        if acc.hash_state == "empty":
            note = (
                "OpenWrt ships root with an empty password and sets it at first console "
                "login; on a deployed device this is a risk only if a login service is "
                "exposed before that."
                if is_openwrt and acc.user == "root"
                else "The account has a login shell and no password."
            )
            out.append(
                _f(
                    "cred.empty_password",
                    acc.user,
                    "high",
                    "high",
                    f"{acc.user} has an empty password",
                    note,
                    ev,
                )
            )
        elif acc.hash_state in (
            "md5crypt",
            "sha256crypt",
            "sha512crypt",
            "des",
            "other",
            "bcrypt",
            "yescrypt",
        ):
            weak_algo = acc.hash_state in WEAK_HASH
            sev: Severity = "high" if acc.weak else "medium"
            detail = (
                f"A password hash for {acc.user} is compiled into the image, so every "
                f"device runs the same one ({acc.hash_state})."
            )
            if acc.weak:
                detail += (
                    f" The password is in a known list: {acc.weak['list']} line {acc.weak['line']}."
                )
            elif weak_algo:
                detail += " The hash uses a weak algorithm that is cheap to crack offline."
            out.append(
                _f(
                    "cred.hardcoded_hash",
                    acc.user,
                    sev,
                    "high",
                    f"{acc.user} has a hard-coded password hash",
                    detail,
                    ev,
                )
            )
        if acc.uid == 0 and acc.user != "root":
            out.append(
                _f(
                    "cred.extra_uid0",
                    acc.user,
                    "high",
                    "high",
                    f"{acc.user} is a second uid-0 account",
                    "An account other than root has uid 0, so it has full privileges.",
                    [_ev(acc.path, acc.line, f"{acc.user}: uid 0")],
                )
            )
    for backup in root.credential_backups:
        out.append(
            _f(
                "cred.backup_file",
                backup["path"],
                "medium",
                "high",
                "A credential backup file ships with hashes",
                "A backup copy of passwd/shadow is in the image and still holds password "
                "hashes, giving an attacker a second copy to crack.",
                [_ev(backup["path"], None, "backup of passwd/shadow with hashes")],
            )
        )
    return out


# --- boot services --------------------------------------------------------------------


def _owned_files(components: Sequence[Component]) -> set[str]:
    owned: set[str] = set()
    for comp in components:
        for f in comp.files:
            owned.add(f.lstrip("/"))
    return owned


def _enabled(services: Iterable[InitService]) -> list[InitService]:
    return [s for s in services if s.enabled_as]


def service_findings(root: RootfsHygiene) -> list[ConfigFinding]:
    out: list[ConfigFinding] = []
    for svc in _enabled(root.services):
        if svc.bind_shell:
            out.append(
                _f(
                    "svc.bind_shell",
                    svc.name,
                    "high",
                    "high",
                    f"{svc.name} starts a bind shell at boot",
                    "An init script enabled at boot runs a listener that executes a shell, "
                    "a classic backdoor pattern.",
                    [_ev(svc.path, None, f"enabled as {svc.enabled_as}")],
                )
            )
    # telnet
    telnet_started = any(s.enabled_as and "telnet" in s.name for s in root.services) or any(
        "telnetd" in e.text for e in root.inittab
    )
    telnet_present = any("telnet" in (s.prog or "") for s in root.services)
    if telnet_started:
        out.append(
            _f(
                "svc.telnet",
                "telnetd",
                "high",
                "high",
                "telnet is started at boot",
                "telnet carries credentials in the clear.",
                [_ev("etc/inittab", None, "telnetd started")],
            )
        )
    elif telnet_present:
        out.append(
            _f(
                "svc.telnet",
                "telnetd",
                "info",
                "medium",
                "a telnet server is present",
                "A telnetd applet or binary is in the image but no boot script starts it.",
                [_ev("usr/sbin/telnetd", None, "telnetd present, not started")],
            )
        )
    out += _upnp_findings(root)
    out += _dropbear_findings(root)
    out += _http_findings(root)
    return out


def _upnp_findings(root: RootfsHygiene) -> list[ConfigFinding]:
    cfg = _find_config(root, "upnpd")
    if cfg is None:
        return []
    enabled = secure_off = allow_all = False
    line = None
    for sec in cfg.sections:
        if sec.type == "upnpd":
            line = sec.line
            if _option(sec, "enabled") == "1" and (
                _option(sec, "enable_upnp") == "1" or _option(sec, "enable_natpmp") == "1"
            ):
                enabled = True
            if _option(sec, "secure_mode") == "0":
                secure_off = True
        if sec.type == "perm_rule" and _option(sec, "action") == "allow":
            addr = _option(sec, "int_addr") or ""
            if addr.startswith("0.0.0.0"):  # noqa: S104 - reading a config value, not binding
                allow_all = True
    if not enabled:
        return []
    sev: Severity = "high" if (secure_off or allow_all) else "medium"
    why = []
    if secure_off:
        why.append("secure_mode is off")
    if allow_all:
        why.append("a perm_rule allows all ports for 0.0.0.0/0")
    detail = (
        "miniupnpd is enabled"
        + (" and " + ", ".join(why) if why else "")
        + ". UPnP lets devices on the network open ports and change forwarding."
    )
    return [
        _f(
            "svc.upnp",
            "miniupnpd",
            sev,
            "high",
            "UPnP/NAT-PMP is enabled",
            detail,
            [_ev(cfg.path, line, "upnpd enabled")],
        )
    ]


def _dropbear_findings(root: RootfsHygiene) -> list[ConfigFinding]:
    cfg = _find_config(root, "dropbear")
    if cfg is None:
        return []
    for sec in cfg.sections:
        if _option(sec, "RootPasswordAuth") == "on" or (
            _option(sec, "PasswordAuth") == "on" and _option(sec, "RootPasswordAuth") is None
        ):
            return [
                _f(
                    "svc.ssh_root_password",
                    "dropbear",
                    "low",
                    "high",
                    "SSH allows password login for root",
                    "dropbear permits root password authentication, which invites brute force "
                    "when a password is set and the service is reachable.",
                    [_ev(cfg.path, sec.line, "RootPasswordAuth on")],
                )
            ]
    return []


def _http_findings(root: RootfsHygiene) -> list[ConfigFinding]:
    cfg = _find_config(root, "uhttpd")
    if cfg is None:
        return []
    for sec in cfg.sections:
        if sec.type != "uhttpd":
            continue
        all_ifaces = "0.0.0.0"  # noqa: S104 - reading a config value, not binding
        listens_http = any(
            o.name == "listen_http"
            and (o.value or "").endswith(":80")
            and (o.value or "").startswith(all_ifaces)
            for o in sec.options
        )
        if listens_http and _option(sec, "redirect_https") != "1":
            return [
                _f(
                    "svc.http_admin",
                    "uhttpd",
                    "low",
                    "high",
                    "the web admin is served over plain HTTP",
                    "uhttpd listens on port 80 on all interfaces without redirecting to HTTPS, "
                    "so the admin UI and its login can be used over clear text.",
                    [_ev(cfg.path, sec.line, "listen_http 0.0.0.0:80, no redirect_https")],
                )
            ]
    return []


# --- crypto, keys, secrets, permissions, data ----------------------------------------


def crypto_findings(root: RootfsHygiene) -> list[ConfigFinding]:
    out: list[ConfigFinding] = []
    wifi = _find_config(root, "wireless")
    if wifi is not None:
        for sec in wifi.sections:
            if sec.type == "wifi-iface" and _option(sec, "encryption") in ("none", "open"):
                ssid = _option(sec, "ssid") or "?"
                out.append(
                    _f(
                        "crypto.wifi_open",
                        ssid,
                        "medium",
                        "high",
                        f"wifi network {ssid} is open",
                        "A configured wifi interface uses no encryption.",
                        [_ev(wifi.path, sec.line, f"ssid {ssid}, encryption none")],
                    )
                )
    signing = root.package_signing
    if "opkg" in signing and not signing["opkg"].get("check_signature"):
        out.append(
            _f(
                "crypto.pkg_signature_off",
                "opkg",
                "high",
                "high",
                "package signature checking is off",
                "opkg.conf does not enable check_signature, so the device installs "
                "unsigned packages.",
                [_ev("etc/opkg.conf", None, "no check_signature")],
            )
        )
    return out


def key_findings(root: RootfsHygiene) -> list[ConfigFinding]:
    out: list[ConfigFinding] = []
    for key in root.keys:
        if key.kind in ("pem_private_key", "dropbear_host_key"):
            label = "a private key" if key.kind == "pem_private_key" else "an SSH host key"
            out.append(
                _f(
                    "key.private_key",
                    key.path,
                    "high",
                    "high",
                    f"{label} ships in the image",
                    f"{key.path} is a non-empty private key baked into the firmware, so "
                    "every device shares it and it cannot be treated as secret.",
                    [
                        _ev(
                            key.path,
                            None,
                            f"{key.kind}, {key.bytes} bytes, sha256 {(key.sha256 or '')[:12]}",
                        )
                    ],
                )
            )
        elif key.kind == "authorized_keys":
            out.append(
                _f(
                    "key.authorized_keys",
                    key.path,
                    "medium",
                    "high",
                    "an authorized_keys file ships in the image",
                    f"{key.path} pre-authorizes an SSH key for login.",
                    [_ev(key.path, None, "authorized_keys present")],
                )
            )
    return out


def secret_findings(root: RootfsHygiene) -> list[ConfigFinding]:
    out: list[ConfigFinding] = []
    for cfg in root.configs:
        for sec in cfg.sections:
            for opt in sec.options:
                if opt.secret and opt.value_type == "literal":
                    out.append(
                        _f(
                            "secret.config_value",
                            f"{cfg.path}:{opt.name}",
                            "medium",
                            "medium",
                            f"a secret value is hard-coded in {cfg.path}",
                            f"The option {opt.name} in {cfg.path} has a literal value "
                            f"({opt.value_len} chars), a hard-coded secret.",
                            [
                                _ev(
                                    cfg.path,
                                    opt.line,
                                    f"option {opt.name} <{opt.value_len} char literal>",
                                )
                            ],
                        )
                    )
    return out


def permission_findings(files: Sequence[JobFile]) -> list[ConfigFinding]:
    out: list[ConfigFinding] = []
    for f in files:
        if "world_writable" not in f.flags or f.kind.value == "symlink":
            continue
        if f.mode & 0o1000:  # sticky directory (e.g. /tmp): not a finding
            continue
        rel = f.rootfs_path or f.path
        sensitive = any(rel.startswith(p) for p in SENSITIVE_WW_PREFIXES) or f.kind.value in (
            "binary",
            "library",
            "kernel_module",
            "script",
        )
        sev: Severity = "high" if sensitive else "medium"
        out.append(
            _f(
                "perm.world_writable",
                rel,
                sev,
                "high",
                f"{rel} is world-writable",
                f"{rel} ({f.kind.value}, mode {oct(f.mode)}) can be modified by any user "
                "or process on the device.",
                [_ev(rel, None, f"mode {oct(f.mode)}")],
            )
        )
    return out


def data_findings(root: RootfsHygiene, ww_paths: set[str]) -> list[ConfigFinding]:
    out: list[ConfigFinding] = []
    for db in root.databases:
        under_web = db.path.startswith(("www", "usr/lib/lua")) or "/luci/" in db.path
        sev: Severity = "medium" if (db.path in ww_paths or under_web) else "low"
        out.append(
            _f(
                "data.database",
                db.path,
                sev,
                "high",
                "a database ships in the image",
                f"{db.path} is a {db.kind} database ({db.size} bytes) shipped in the "
                "firmware; it may hold data that should not be baked in.",
                [_ev(db.path, None, f"{db.kind}, {db.size} bytes")],
            )
        )
    return out


# --- driver ---------------------------------------------------------------------------


def _is_openwrt(components: Sequence[Component]) -> bool:
    return any(c.name == "openwrt" for c in components)


def service_inventory(root: RootfsHygiene, components: Sequence[Component]) -> list[dict[str, Any]]:
    owned = _owned_files(components)
    inv: list[dict[str, Any]] = []
    for svc in _enabled(root.services):
        prog = (svc.prog or "").lstrip("/")
        inv.append(
            {
                "name": svc.name,
                "enabled_as": svc.enabled_as,
                "prog": svc.prog,
                "packaged": bool(prog) and ("$" in prog or prog in owned),
            }
        )
    return sorted(inv, key=lambda s: s["enabled_as"] or "")


def evaluate(
    output: HygieneOutput, files: Sequence[JobFile], components: Sequence[Component]
) -> tuple[list[ConfigFinding], list[dict[str, Any]]]:
    """All findings over every root filesystem, plus the enabled-service inventory."""
    is_openwrt = _is_openwrt(components)
    ww_paths = {(f.rootfs_path or f.path) for f in files if "world_writable" in f.flags}
    findings: list[ConfigFinding] = []
    inventory: list[dict[str, Any]] = []
    for root in output.roots:
        findings += credential_findings(root, is_openwrt)
        findings += service_findings(root)
        findings += crypto_findings(root)
        findings += key_findings(root)
        findings += secret_findings(root)
        findings += data_findings(root, ww_paths)
        inventory += service_inventory(root, components)
    findings += permission_findings(files)
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    findings.sort(key=lambda f: (order[f.severity], f.rule_id, f.subject))
    return _dedupe(findings), inventory


def _dedupe(findings: list[ConfigFinding]) -> list[ConfigFinding]:
    seen: set[tuple[str, str]] = set()
    out: list[ConfigFinding] = []
    for f in findings:
        key = (f.rule_id, f.subject)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out
