"""The hygiene rules (firmsift/config_checks/rules.py): each fires on the evidence it should
and stays quiet otherwise. Inputs are synthetic, so no firmware or sandbox is needed."""

from __future__ import annotations

from typing import Any

from firmsift.config_checks import rules
from firmsift.schemas import (
    Component,
    ConfigFinding,
    CpeSource,
    FileKind,
    HygieneOutput,
    JobFile,
    RootfsHygiene,
    VersionKind,
)


def _file(
    path: str, kind: str = "config", mode: int = 0o644, flags: list[str] | None = None
) -> JobFile:
    return JobFile(
        path=path,
        rootfs="r",
        rootfs_path=path,
        kind=FileKind(kind),
        size=1,
        mode=mode,
        sha256=None,
        link_target=None,
        flags=flags or [],
        detail=None,
    )


def _component(name: str, files: list[str] | None = None) -> Component:
    return Component(
        bom_ref=name,
        name=name,
        version="1",
        version_kind=VersionKind.RELEASE,
        type="application",
        cpe=None,
        cpe_source=CpeSource.NONE,
        purl=None,
        confidence=1.0,
        methods=[],
        packages=[],
        files=files or [],
        properties={},
    )


def _root(**kw: Any) -> RootfsHygiene:
    base: dict[str, Any] = {
        "path": ".",
        "accounts": [],
        "credential_backups": [],
        "configs": [],
        "services": [],
        "inittab": [],
        "package_signing": {},
        "keys": [],
        "databases": [],
    }
    base.update(kw)
    return RootfsHygiene.model_validate(base)


def _out(root: RootfsHygiene) -> HygieneOutput:
    return HygieneOutput(version=1, roots=[root], wordlists=[])


def _rules(findings: list[ConfigFinding]) -> set[str]:
    return {f.rule_id for f in findings}


def test_hardcoded_hash_and_weak_and_extra_uid0() -> None:
    root = _root(
        accounts=[
            {
                "user": "root",
                "uid": 0,
                "shell": "/bin/ash",
                "hash_state": "md5crypt",
                "path": "etc/shadow",
                "line": 1,
                "weak": {"list": "mirai", "line": 7},
            },
            {
                "user": "admin2",
                "uid": 0,
                "shell": "/bin/ash",
                "hash_state": "sha512crypt",
                "path": "etc/shadow",
                "line": 2,
            },
            {
                "user": "svc",
                "uid": 5,
                "shell": "/bin/false",
                "hash_state": "md5crypt",
                "path": "etc/shadow",
                "line": 3,
            },
        ]
    )
    findings, _ = rules.evaluate(_out(root), [], [])
    ids = {(f.rule_id, f.subject): f for f in findings}
    assert ids[("cred.hardcoded_hash", "root")].severity == "high"  # weak -> high
    assert "known list" in ids[("cred.hardcoded_hash", "root")].detail
    assert ids[("cred.extra_uid0", "admin2")].severity == "high"
    # svc has a nologin shell, so no credential finding for it
    assert ("cred.hardcoded_hash", "svc") not in ids


def test_empty_password_notes_openwrt_default_only_for_openwrt_root() -> None:
    root = _root(
        accounts=[
            {
                "user": "root",
                "uid": 0,
                "shell": "/bin/ash",
                "hash_state": "empty",
                "path": "etc/shadow",
                "line": 1,
            }
        ]
    )
    f_ow = rules.credential_findings(root, is_openwrt=True)[0]
    f_other = rules.credential_findings(root, is_openwrt=False)[0]
    assert "first" in f_ow.detail and "first" not in f_other.detail


def test_upnp_high_when_insecure_medium_otherwise() -> None:
    insecure = _root(
        configs=[
            {
                "path": "etc/config/upnpd",
                "sections": [
                    {
                        "type": "upnpd",
                        "name": None,
                        "line": 1,
                        "options": [
                            {"kind": "option", "name": "enabled", "value": "1", "line": 2},
                            {"kind": "option", "name": "enable_upnp", "value": "1", "line": 3},
                            {"kind": "option", "name": "secure_mode", "value": "0", "line": 4},
                        ],
                    }
                ],
            }
        ]
    )
    assert rules._upnp_findings(insecure)[0].severity == "high"
    safe = _root(
        configs=[
            {
                "path": "etc/config/upnpd",
                "sections": [
                    {
                        "type": "upnpd",
                        "name": None,
                        "line": 1,
                        "options": [
                            {"kind": "option", "name": "enabled", "value": "1", "line": 2},
                            {"kind": "option", "name": "enable_upnp", "value": "1", "line": 3},
                            {"kind": "option", "name": "secure_mode", "value": "1", "line": 4},
                        ],
                    }
                ],
            }
        ]
    )
    assert rules._upnp_findings(safe)[0].severity == "medium"
    disabled = _root(
        configs=[
            {
                "path": "etc/config/upnpd",
                "sections": [
                    {
                        "type": "upnpd",
                        "name": None,
                        "line": 1,
                        "options": [{"kind": "option", "name": "enabled", "value": "0", "line": 2}],
                    }
                ],
            }
        ]
    )
    assert rules._upnp_findings(disabled) == []


def test_bind_shell_and_telnet() -> None:
    root = _root(
        services=[
            {
                "name": "backd",
                "path": "etc/init.d/backd",
                "prog": None,
                "enabled_as": "S96backd",
                "bind_shell": True,
            }
        ],
        inittab=[{"line": 1, "text": "::askconsole:/usr/sbin/telnetd -l /bin/login"}],
    )
    ids = _rules(rules.service_findings(root))
    assert "svc.bind_shell" in ids
    assert "svc.telnet" in ids


def test_open_wifi_and_package_signing() -> None:
    root = _root(
        configs=[
            {
                "path": "etc/config/wireless",
                "sections": [
                    {
                        "type": "wifi-iface",
                        "name": None,
                        "line": 1,
                        "options": [
                            {"kind": "option", "name": "ssid", "value": "Net", "line": 2},
                            {"kind": "option", "name": "encryption", "value": "none", "line": 3},
                        ],
                    }
                ],
            }
        ],
        package_signing={"opkg": {"check_signature": False}},
    )
    ids = _rules(rules.crypto_findings(root))
    assert "crypto.wifi_open" in ids and "crypto.pkg_signature_off" in ids


def test_private_key_but_not_empty_host_key() -> None:
    root = _root(
        keys=[
            {
                "path": "etc/dropbear/dropbear_rsa_host_key",
                "kind": "dropbear_host_key",
                "bytes": 400,
                "sha256": "ab" * 32,
            },
            {
                "path": "etc/dropbear/dropbear_ed25519_host_key",
                "kind": "dropbear_host_key_empty",
                "bytes": 0,
                "sha256": None,
            },
        ]
    )
    findings = rules.key_findings(root)
    assert len(findings) == 1 and findings[0].subject.endswith("rsa_host_key")


def test_world_writable_severity_by_location() -> None:
    files = [
        _file("etc/config/network", mode=0o777, flags=["world_writable"]),
        _file("srv/data.txt", kind="other", mode=0o666, flags=["world_writable"]),
        _file("tmp", kind="other", mode=0o1777, flags=["world_writable"]),  # sticky dir: skip
        _file("usr/bin/tool", kind="symlink", mode=0o777, flags=["world_writable"]),  # symlink
    ]
    findings = rules.permission_findings(files)
    by = {f.subject: f.severity for f in findings}
    assert by["etc/config/network"] == "high"
    assert by["srv/data.txt"] == "medium"
    assert "tmp" not in by and "usr/bin/tool" not in by


def test_database_severity_and_clean_root_is_quiet() -> None:
    root = _root(
        databases=[
            {"path": "www/sensordata.db", "kind": "sqlite", "size": 12288},
            {"path": "srv/plain.db", "kind": "sqlite", "size": 10},
        ]
    )
    findings = rules.data_findings(root, ww_paths=set())
    by = {f.subject: f.severity for f in findings}
    assert by["www/sensordata.db"] == "medium"  # under a web dir
    assert by["srv/plain.db"] == "low"
    # A clean root yields nothing at all.
    assert rules.evaluate(_out(_root()), [], [_component("openwrt")])[0] == []
