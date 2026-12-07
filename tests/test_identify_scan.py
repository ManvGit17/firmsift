"""The identification scanner, run on the host against synthetic trees (no firmware)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from firmsift.identify import scan
from firmsift.schemas import IdentifyOutput

ELF = b"\x7fELF\x01\x02\x01" + bytes(9)

STATUS = b"""Package: dnsmasq
Version: 2.80-16.3
Depends: libc
Status: install user installed
Architecture: mips_24kc

Package: busybox
Version: 1.30.1-6
Status: install user installed
Architecture: mips_24kc

Package: removed
Version: 1.0-1
Status: deinstall user not-installed
Architecture: mips_24kc

Package: ../../etc/passwd
Version: 1
Status: install user installed

Package: wpad-basic
Version: 2019-08-08-ca8c2bd2-8
Provides: hostapd, wpa-supplicant
Status: install user installed
Architecture: mips_24kc
"""

DNSMASQ_CONTROL = b"""Package: dnsmasq
Version: 2.80-16.3
Source: package/network/services/dnsmasq
SourceName: dnsmasq
License: GPL-2.0
CPE-ID: cpe:/a:thekelleys:dnsmasq
Description:  It is intended to provide
 coupled DNS and DHCP service to a LAN.
"""


def put(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def rootfs(base: Path) -> Path:
    for d in ("etc", "bin", "lib", "usr"):
        (base / d).mkdir(parents=True, exist_ok=True)
    return base


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    root = tmp_path / "extract"
    fs = rootfs(root / "image_extract" / "fs")
    info = fs / "usr/lib/opkg/info"
    put(fs / "usr/lib/opkg/status", STATUS)
    put(info / "dnsmasq.control", DNSMASQ_CONTROL)
    put(info / "dnsmasq.list", b"/usr/sbin/dnsmasq\n/etc/config/dhcp\t0644\n\n/\n")
    put(info / "busybox.control", b"Package: busybox\nSource: package/utils/busybox\n")
    put(info / "busybox.list", b"/bin/busybox\n")
    put(
        info / "wpad-basic.control",
        b"Package: wpad-basic\nSource: package/network/services/hostapd\n",
    )
    put(fs / "usr/lib/os-release", b'NAME="OpenWrt"\nVERSION_ID="19.07.10"\nID=openwrt\n# x\n')
    (fs / "etc/os-release").symlink_to("../usr/lib/os-release")
    put(fs / "etc/openwrt_release", b"DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='19.07.10'\n")
    (fs / "lib/modules/4.14.275").mkdir(parents=True)
    (fs / "lib/modules/not-a-version").mkdir()
    put(fs / "bin/busybox", ELF + b"\0BusyBox v1.30.1 (2022-04-16)\0")
    put(fs / "usr/sbin/wpad", ELF + b"\0hostapd v2.9\nUser space\0wpa_supplicant v2.9\nC\0")
    put(fs / "usr/sbin/dnsmasq", ELF + b"\0no banner here\0")
    put(fs / "usr/share/readme.txt", b"BusyBox v9.9.9 is mentioned in a text file")
    kernel = b"\0" * (scan.OUTSIDE_MIN_BYTES) + b"Linux version 4.14.275 (builder@host)\0"
    put(root / "image_extract/512-1605518.lzma_extract/lzma.uncompressed", kernel)
    put(root / "image_extract/small.bin", b"Linux version 9.9.9 (x)")  # outside, too small
    return root


def run(root: Path) -> dict[str, Any]:
    result: dict[str, Any] = {"version": 1, **scan.scan(str(root))}
    IdentifyOutput.model_validate(result)  # the host's contract
    return result


def test_opkg_database_and_releases(tree: Path) -> None:
    result = run(tree)
    (fs,) = result["rootfs"]
    assert fs["path"] == "image_extract/fs"
    assert fs["package_manager"] == "opkg"
    assert fs["os_release"] == {"NAME": "OpenWrt", "VERSION_ID": "19.07.10", "ID": "openwrt"}
    assert fs["openwrt_release"]["DISTRIB_RELEASE"] == "19.07.10"
    assert fs["module_dirs"] == ["4.14.275"]

    pkgs = {p["name"]: p for p in fs["packages"]}
    assert set(pkgs) == {"dnsmasq", "busybox", "wpad-basic"}  # not-installed and bad name skipped
    assert any("invalid package name" in n for n in fs["notes"])
    dns = pkgs["dnsmasq"]
    assert dns["version"] == "2.80-16.3"
    assert dns["source"] == "package/network/services/dnsmasq"
    assert dns["cpe_id"] == "cpe:/a:thekelleys:dnsmasq"
    assert dns["license"] == "GPL-2.0"
    assert dns["files"] == ["usr/sbin/dnsmasq", "etc/config/dhcp"]
    assert pkgs["wpad-basic"]["provides"] == ["hostapd", "wpa-supplicant"]
    assert pkgs["wpad-basic"]["files"] == []  # no .list file


def test_signatures(tree: Path) -> None:
    hits = {(h["component"], h["version"]): h for h in run(tree)["signatures"]}
    assert set(hits) == {
        ("busybox", "1.30.1"),
        ("hostapd", "2.9"),
        ("wpa_supplicant", "2.9"),
        ("linux", "4.14.275"),
    }
    busybox = hits[("busybox", "1.30.1")]
    assert busybox["locations"] == [
        {
            "path": "image_extract/fs/bin/busybox",
            "rootfs": "image_extract/fs",
            "rootfs_path": "bin/busybox",
        }
    ]
    kernel = hits[("linux", "4.14.275")]["locations"][0]
    assert kernel["rootfs"] is None  # found in the kernel image outside the rootfs


def test_symlinked_database_is_not_followed(tmp_path: Path) -> None:
    outside = tmp_path / "secret-status"
    put(outside, STATUS)
    fs = rootfs(tmp_path / "extract" / "fs")
    (fs / "usr/lib/opkg").mkdir(parents=True)
    (fs / "usr/lib/opkg/status").symlink_to(outside)
    (fs / "usr/lib/os-release").symlink_to(outside)
    (fs_r,) = run(tmp_path / "extract")["rootfs"]
    assert fs_r["package_manager"] is None
    assert fs_r["packages"] == []
    assert fs_r["os_release"] is None


def test_dpkg_and_apk(tmp_path: Path) -> None:
    fs = rootfs(tmp_path / "extract")
    put(
        fs / "var/lib/dpkg/status",
        b"Package: libssl1.1\nStatus: install ok installed\nVersion: 1.1.1n-0+deb11u3\n"
        b"Architecture: armhf\nSource: openssl (1.1.1n-0+deb11u3)\n\n"
        b"Package: gone\nStatus: deinstall ok config-files\nVersion: 1\n",
    )
    put(fs / "var/lib/dpkg/info/libssl1.1:armhf.list", b"/usr/lib/libssl.so.1.1\n")
    put(fs / "lib/apk/db/installed", b"P:x\nV:1\n")
    (fs_r,) = run(tmp_path / "extract")["rootfs"]
    assert fs_r["package_manager"] == "dpkg"
    (pkg,) = fs_r["packages"]
    assert pkg["source"] == "openssl"
    assert pkg["files"] == ["usr/lib/libssl.so.1.1"]
    assert fs_r["apk_db"] is True
    assert any("only dpkg" in n for n in fs_r["notes"])


APK_DB = (
    b"C:Q1abc=\nP:dnsmasq\nV:2.93-r1\nA:mips_24kc\nL:GPL-2.0\n"
    b"o:feeds/base/network/services/dnsmasq\np:dnsmasq-any so:libx.so=1\n"
    b"F:etc\nR:dnsmasq.conf\nZ:Q1x=\nF:usr/sbin\nR:dnsmasq\nR:../evil\n\n"
    b"P:bad name\nV:1\n\n"
    b"P:kernel\nV:6.12.112~7f15b2e770f44b07009c08f8e8971baf-r1\no:package/kernel/linux\n"
)


def test_apk_database(tmp_path: Path) -> None:
    fs = rootfs(tmp_path / "extract")
    put(fs / "lib/apk/db/installed", APK_DB)
    (fs_r,) = run(tmp_path / "extract")["rootfs"]
    assert fs_r["package_manager"] == "apk" and fs_r["apk_db"] is True
    dns, kernel = fs_r["packages"]
    assert (dns["name"], dns["version"], dns["source_name"]) == ("dnsmasq", "2.93-r1", "dnsmasq")
    assert dns["files"] == ["etc/dnsmasq.conf", "usr/sbin/dnsmasq"]  # "../evil" dropped
    assert dns["provides"] == ["dnsmasq-any", "so:libx.so"]
    assert dns["cpe_id"] is None and dns["manager"] == "apk"
    assert kernel["source"] == "package/kernel/linux"
    assert any("invalid package name" in n for n in fs_r["notes"])


def test_hostile_content(tmp_path: Path) -> None:
    fs = rootfs(tmp_path / "extract")
    garbage = os.urandom(4096) + b"\0Version: \xff\xfe\n"
    put(fs / "usr/lib/opkg/status", b"Package: x\x00y\nStatus: installed\n\n" + garbage)
    put(fs / "usr/lib/os-release", b"ID=$(reboot)\nVERSION_ID=" + b"9" * 5000 + b"\n=bad\n")
    put(fs / "bin/huge", ELF + b"A" * 100 + b"BusyBox v1.2" + b"3" * 10_000)
    result = run(tmp_path / "extract")
    (fs_r,) = result["rootfs"]
    assert fs_r["os_release"]["ID"] == "$(reboot)"  # kept as text, never evaluated
    assert len(fs_r["os_release"]["VERSION_ID"]) == scan.MAX_FIELD
    # The bounded pattern takes at most three digits per part.
    assert {h["version"] for h in result["signatures"]} == {"1.233"}
    json.dumps(result)  # always serialisable


def test_size_limits(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fs = rootfs(tmp_path / "extract")
    put(fs / "bin/big", ELF + b"x" * 200)
    put(fs / "bin/small", ELF + b"BusyBox v1.0.0")
    monkeypatch.setattr(scan, "SIG_FILE_LIMIT", 100)
    stats = run(tmp_path / "extract")["scanned"]
    assert stats["skipped_large"] == 1
    assert stats["files"] == 1


def test_main_prints_valid_json(tree: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert scan.main([str(tree)]) == 0
    IdentifyOutput.model_validate_json(capsys.readouterr().out)
