"""Reference data (ADR 0008): parsing, hash checks and indexing, with no network."""

from __future__ import annotations

import hashlib
import io
import json
import lzma
import tarfile
from pathlib import Path
from typing import IO

import pytest

from firmsift.reachability import refdata as rd

KMV_19 = """\
LINUX_RELEASE?=1
LINUX_VERSION-4.14 = .275
LINUX_KERNEL_HASH-4.14.275 = 100a9960fb2d8e079c9feeef640715a7fb749ed728a57e427f9e2443212e58f9
"""
KERNEL_66 = """\
LINUX_VERSION-6.6 = .144
LINUX_KERNEL_HASH-6.6.144 = ec19b8307b495078cdc03749e63cb3802ac23cf6122c82eb9719feeb4557ecc3
"""
MAC80211_19 = """\
PKG_NAME:=mac80211
PKG_VERSION:=4.19.237-1
PKG_RELEASE:=1
PKG_SOURCE_URL:=@KERNEL/linux/kernel/projects/backports/stable/v4.19.237/
PKG_HASH:=e40ce1f4b707d5b1b5da3f4470f1ccf4f565602323424c89d956069df701bffd
PKG_SOURCE:=backports-$(PKG_VERSION).tar.xz
"""
MAC80211_24 = """\
PKG_VERSION:=6.12.96
PKG_SOURCE_URL:=https://github.com/openwrt/backports/releases/download/backports-v$(PKG_VERSION)
PKG_HASH:=816882e80cd6eb7f10d2851f634ca7964eb47a62f64eff4bf6f92ffdf8593650
PKG_SOURCE:=backports-$(PKG_VERSION).tar.zst
"""


def _write(root: Path, rel: str, text: str) -> None:
    (root / rel).parent.mkdir(parents=True, exist_ok=True)
    (root / rel).write_text(text)


def test_kernel_source_from_both_openwrt_layouts(tmp_path: Path) -> None:
    _write(tmp_path / "a", "include/kernel-version.mk", KMV_19)
    src = rd.kernel_source(tmp_path / "a", "4.14.275")
    assert src.url == "https://cdn.kernel.org/pub/linux/kernel/v4.x/linux-4.14.275.tar.xz"
    assert src.sha256.startswith("100a9960") and src.hash_from == "include/kernel-version.mk"
    _write(tmp_path / "b", "include/kernel-6.6", KERNEL_66)
    _write(tmp_path / "b", "include/kernel-version.mk", "LINUX_RELEASE?=1\n")
    src = rd.kernel_source(tmp_path / "b", "6.6.144")
    assert src.url.endswith("/v6.x/linux-6.6.144.tar.xz") and src.sha256.startswith("ec19b830")
    with pytest.raises(rd.RefDataError):
        rd.kernel_source(tmp_path / "b", "6.6.145")
    # 25.12 moved the file to target/linux/generic/
    _write(tmp_path / "c", "target/linux/generic/kernel-6.6", KERNEL_66)
    src = rd.kernel_source(tmp_path / "c", "6.6.144")
    assert src.hash_from == "target/linux/generic/kernel-6.6"


def test_backports_source_expands_openwrt_variables(tmp_path: Path) -> None:
    _write(tmp_path / "a", "package/kernel/mac80211/Makefile", MAC80211_19)
    src = rd.backports_source(tmp_path / "a")
    assert src.version == "4.19.237"
    assert src.url == (
        "https://cdn.kernel.org/pub/linux/kernel/projects/backports/stable/v4.19.237/"
        "backports-4.19.237-1.tar.xz"
    )
    _write(tmp_path / "b", "package/kernel/mac80211/Makefile", MAC80211_24)
    src = rd.backports_source(tmp_path / "b")
    assert src.version == "6.12.96"
    assert src.url == (
        "https://github.com/openwrt/backports/releases/download/backports-v6.12.96/"
        "backports-6.12.96.tar.zst"
    )
    _write(
        tmp_path / "c",
        "package/kernel/mac80211/Makefile",
        "PKG_VERSION:=2017-11-01\nPKG_SOURCE_URL:=http://mirror2.openwrt.org/sources\n"
        f"PKG_HASH:={'8' * 64}\nPKG_SOURCE:=backports-$(PKG_VERSION).tar.xz\n",
    )
    src = rd.backports_source(tmp_path / "c")  # 18.06
    assert src.version == "2017-11-01"
    assert src.url == "https://mirror2.openwrt.org/sources/backports-2017-11-01.tar.xz"


def _opener(payloads: dict[str, bytes]) -> rd.Opener:
    def open_url(url: str) -> IO[bytes]:
        if url not in payloads:
            raise OSError(f"404 {url}")
        return io.BytesIO(payloads[url])

    return open_url


def test_download_rejects_a_wrong_hash_and_keeps_nothing(tmp_path: Path) -> None:
    data = b"tarball bytes"
    url = "https://cdn.kernel.org/x.tar.xz"
    good = hashlib.sha256(data).hexdigest()
    dest = tmp_path / "x.tar.xz"
    with pytest.raises(rd.RefDataError, match="does not match"):
        rd.download(url, dest, "0" * 64, 1000, _opener({url: data}))
    assert not dest.exists() and not list(tmp_path.iterdir())
    with pytest.raises(rd.RefDataError, match="exceeds"):
        rd.download(url, dest, good, 5, _opener({url: data}))
    assert not list(tmp_path.iterdir())
    assert rd.download(url, dest, good, 1000, _opener({url: data})) == (good, len(data))
    assert dest.read_bytes() == data


def _tar_xz(files: dict[str, str], top: str = "linux-1.0") -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for rel, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(f"{top}/{rel}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        link = tarfile.TarInfo(f"{top}/link")
        link.type = tarfile.SYMTYPE
        link.linkname = "../../etc/passwd"
        tar.addfile(link)
    return lzma.compress(raw.getvalue())


def test_index_tar_stream_lists_files_makefiles_and_exports() -> None:
    blob = _tar_xz(
        {
            "Makefile": "obj-y += fs/\n",
            "fs/Makefile": "obj-$(CONFIG_EXT4_FS) += ext4.o\n",
            "fs/ext4.c": "int f(void){}\nEXPORT_SYMBOL_GPL(ext4_thing);\nEXPORT_SYMBOL(x2);\n",
            "fs/inc.h": "EXPORT_SYMBOL(not_counted);\n",
            "arch/mips/lib.S": "EXPORT_SYMBOL(memcpy)\n",
        }
    )
    index = rd.index_tar_stream(io.BytesIO(blob), "r|xz")
    assert index["files"] == sorted(
        ["Makefile", "fs/Makefile", "fs/ext4.c", "fs/inc.h", "arch/mips/lib.S"]
    )
    assert index["kbuild"]["fs/Makefile"].startswith("obj-$(CONFIG_EXT4_FS)")
    assert index["exports"] == {
        "ext4_thing": ["fs/ext4.c"],
        "x2": ["fs/ext4.c"],
        "memcpy": ["arch/mips/lib.S"],
    }


def test_patch_targets_finds_changed_and_created_files() -> None:
    diff = (
        "--- a/drivers/net/Makefile\n+++ b/drivers/net/Makefile\n@@ -1 +1,2 @@\n+obj-y += x.o\n"
        "--- /dev/null\n+++ b/drivers/net/x.c\n@@ -0,0 +1 @@\n+int x;\n"
    )
    touched, added = rd.patch_targets(diff)
    assert touched == {"drivers/net/Makefile", "drivers/net/x.c"}
    assert added == {"drivers/net/x.c"}


def test_parse_vulns_record() -> None:
    record = {
        "cveMetadata": {"cveId": "CVE-2024-1234"},
        "containers": {
            "cna": {
                "affected": [
                    {
                        "product": "Linux",
                        "programFiles": ["fs/binfmt_elf.c", "../escape.c"],
                        "defaultStatus": "unaffected",
                        "versions": [
                            {
                                "version": "abc",
                                "lessThan": "a" * 40,
                                "versionType": "git",
                                "status": "affected",
                            },
                        ],
                    },
                    {
                        "product": "Linux",
                        "defaultStatus": "affected",
                        "versions": [
                            {"version": "5.10", "status": "affected"},
                            {
                                "version": "0",
                                "lessThan": "5.10",
                                "status": "unaffected",
                                "versionType": "semver",
                            },
                        ],
                    },
                ]
            }
        },
    }
    parsed = rd.parse_vulns_record(record)
    assert parsed is not None
    cve, entry = parsed
    assert cve == "CVE-2024-1234"
    assert entry["files"] == ["fs/binfmt_elf.c"]
    assert entry["fixes"] == ["a" * 40]
    assert {
        "version": "0",
        "lessThan": "5.10",
        "status": "unaffected",
        "versionType": "semver",
    } in entry["versions"]
    assert rd.parse_vulns_record({"cveMetadata": {"cveId": "nope"}}) is None


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        (
            "https://github.com/openwrt/luci/commit/0123456789abcdef0123456789abcdef01234567",
            "https://github.com/openwrt/luci/commit/0123456789abcdef0123456789abcdef01234567.patch",
        ),
        (
            "https://github.com/a/b/pull/12/commits/0123456789abcdef",
            "https://github.com/a/b/commit/0123456789abcdef.patch",
        ),
        ("https://github.com/a/b/issues/3", None),
        (
            "https://source.denx.de/u-boot/u-boot/-/commit/0123456789abcdef",
            "https://source.denx.de/u-boot/u-boot/-/commit/0123456789abcdef.patch",
        ),
        (
            "http://thekelleys.org.uk/gitweb/?p=dnsmasq.git%3Ba=commit%3Bh=0123456789abcdef",
            "https://thekelleys.org.uk/gitweb/?p=dnsmasq.git;h=0123456789abcdef;a=commitdiff_plain",
        ),
        (
            "https://git.openwrt.org/?p=project/procd.git;a=commit;h=0123456789abcdef",
            "https://git.openwrt.org/?p=project/procd.git;h=0123456789abcdef;a=commitdiff_plain",
        ),
        (
            "https://git.busybox.net/busybox/commit/?id=0123456789abcdef",
            "https://git.busybox.net/busybox/patch/?id=0123456789abcdef",
        ),
        (
            "https://git.w1.fi/cgit/hostap/commit/?id=0123456789abcdef",
            "https://git.w1.fi/cgit/hostap/patch/?id=0123456789abcdef",
        ),
        (
            "https://w1.fi/security/2019-1/0001-fix.patch",
            "https://w1.fi/security/2019-1/0001-fix.patch",
        ),
        ("https://w1.fi/security/2019-1/", None),
        ("ftp://example.org/x.patch", None),
    ],
)
def test_patch_url(url: str, expected: str | None) -> None:
    assert rd.patch_url(url) == expected


def test_fetch_patch_keeps_only_diffs(tmp_path: Path) -> None:
    good = "https://github.com/a/b/commit/0123456.patch"
    html = "https://github.com/a/b/commit/89abcde.patch"
    opener = _opener(
        {good: b"From x\n---\ndiff --git a/x.c b/x.c\n--- a/x.c\n+++ b/x.c\n", html: b"<html>"}
    )
    assert "file" in rd.fetch_patch(good, tmp_path, opener)
    assert rd.fetch_patch(html, tmp_path, opener) == {"error": "not a diff"}
    assert rd.fetch_patch("https://github.com/missing", tmp_path, opener)["error"].startswith("404")
    assert [p.name for p in (tmp_path / "patches").iterdir()] == [f"{rd.url_key(good)}.patch"]


def test_openwrt_patterns_reject_odd_targets() -> None:
    assert "/target/linux/ath79/" in rd.openwrt_patterns("ath79")
    with pytest.raises(rd.RefDataError):
        rd.openwrt_patterns("../x")


def test_sync_end_to_end_with_fakes(tmp_path: Path) -> None:
    """An OpenWrt 'checkout', a kernel tarball and a patch, all served by fakes."""
    kernel = _tar_xz(
        {"Makefile": "obj-y += fs/\n", "fs/a.c": "EXPORT_SYMBOL(a);\n"}, "linux-4.14.275"
    )
    digest = hashlib.sha256(kernel).hexdigest()
    root = tmp_path / "refdata"

    def runner(args: list[str], cwd: Path | None) -> str:
        if args[0] == "clone":
            dest = Path(args[-1])
            (dest / ".git").mkdir(parents=True)
            _write(dest, "include/kernel-version.mk", f"LINUX_KERNEL_HASH-4.14.275 = {digest}\n")
            _write(dest, "target/linux/generic/config-4.14", "CONFIG_A=y\n")
            _write(dest, "target/linux/ath79/generic/config-default", "# CONFIG_B is not set\n")
            _write(
                dest,
                "target/linux/generic/hack-4.14/100-x.patch",
                "--- /dev/null\n+++ b/drivers/x.c\n@@ -0,0 +1 @@\n+x\n",
            )
            _write(dest, "target/linux/ath79/files/drivers/y.c", "y\n")
            return ""
        if args[0] == "rev-parse":
            return "c" * 40 + "\n"
        return ""

    feeds = tmp_path / "nvdcve-2.0-2020.json.gz"
    import gzip  # noqa: PLC0415

    with gzip.open(feeds, "wt") as fh:
        json.dump(
            {
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2020-1",
                            "references": [{"url": "https://github.com/a/b/commit/0123456"}],
                        }
                    }
                ]
            },
            fh,
        )
    patch = b"diff --git a/x.c b/x.c\n--- a/x.c\n+++ b/x.c\n@@ -1 +1 @@ int f(void)\n-a\n+b\n"
    url = "https://cdn.kernel.org/pub/linux/kernel/v4.x/linux-4.14.275.tar.xz"
    report = rd.sync(
        root,
        [rd.Want("19.07.10", "ath79/generic", "4.14.275", frozenset({"CVE-2020-1"}))],
        nvd_feeds=[feeds],
        unblob_image="unused",
        tarball_opener=_opener({url: kernel}),
        patch_opener=_opener({"https://github.com/a/b/commit/0123456.patch": patch}),
        runner=runner,
        with_vulns=False,
    )
    assert any("linux-4.14.275" in d for d in report.done), report
    index = json.loads((root / "openwrt" / "v19.07.10.json").read_text())
    assert index["kernel_added"] == ["drivers/x.c", "drivers/y.c"]
    assert set(index["configs"]) == {
        "target/linux/generic/config-4.14",
        "target/linux/ath79/generic/config-default",
    }
    tree = rd.read_json_gz(root / index["linux_tree"])
    assert tree["exports"] == {"a": ["fs/a.c"]}
    assert not list((root / "downloads").iterdir())  # tarball deleted after indexing
    manifest = json.loads((root / "manifest.json").read_text())["items"]
    assert manifest["tree:linux-4.14.275"]["sha256"] == digest
    assert json.loads((root / "patches" / "index.json").read_text())[
        "https://github.com/a/b/commit/0123456.patch"
    ]["size"] == len(patch)
    # backports Makefile missing → a warning, never a guess
    assert any("mac80211" in w for w in report.warnings)


def test_want_for_job() -> None:
    class C:
        def __init__(self, name: str, version: str | None, props: dict[str, str]) -> None:
            self.name, self.version, self.properties = name, version, props

    class M:
        def __init__(self, comp: str, cve: str, kind: str) -> None:
            self.component, self.cve_id, self.match_kind = comp, cve, kind

    want = rd.want_for_job(
        [C("openwrt", "19.07.10", {"firmsift:board": "ath79/generic"}), C("linux", "4.14.275", {})],
        [
            M("busybox", "CVE-1", "exact"),
            M("linux", "CVE-2", "exact"),
            M("dnsmasq", "CVE-3", "name_only"),
        ],
    )
    assert want == rd.Want("19.07.10", "ath79/generic", "4.14.275", frozenset({"CVE-1"}))
    snap = rd.want_for_job([C("openwrt", "SNAPSHOT", {})], [])
    assert snap.openwrt_version is None


def test_parse_kmods() -> None:
    text = (
        "define KernelPackage/usb-net\n"
        "  SUBMENU:=$(USB_MENU)\n"
        "  KCONFIG:=CONFIG_USB_USBNET \\n"
        "\tCONFIG_USB_NET_DRIVERS=y \\n"
        "\tCONFIG_OLD=m@lt5.4\n"
        "  FILES:=$(LINUX_DIR)/drivers/net/usb/usbnet.ko \\n"
        "\t$(LINUX_DIR)/drivers/net/mii.ko\n"
        "  AUTOLOAD:=$(call AutoProbe,usbnet)\n"
        "endef\n"
        "KCONFIG:=CONFIG_OUTSIDE\n"
        "define KernelPackage/nf-reject\n"
        "  KCONFIG:= \\\n"
        "\tCONFIG_NETFILTER=y \\\n"
        "\t$(KCONFIG_NF_REJECT)\n"
        "  FILES:=$(foreach mod,$(NF_REJECT-m),$(LINUX_DIR)/net/$(mod).ko)\n"
        "endef\n"
    )
    assert rd.parse_kmods(text) == {
        "usb-net": {
            "kconfig": {"CONFIG_USB_USBNET": "m", "CONFIG_USB_NET_DRIVERS": "y", "CONFIG_OLD": "m"},
            "files": ["drivers/net/usb/usbnet.ko", "drivers/net/mii.ko"],
        },
        "nf-reject": {"kconfig": {"CONFIG_NETFILTER": "y"}, "files": []},
    }


def test_parse_kconfig() -> None:
    text = (
        'config EXT4_FS\n\ttristate "The Extended 4 filesystem"\n\tselect JBD2\n'
        "\tselect FS_MBCACHE if EXT4_FS_XATTR\n\thelp\n\t  select NOT_A_SELECT\n\n"
        "config JBD2\n\ttristate\n\tdefault n\n"
        'menuconfig COND\n\tbool "x" if EXPERT\n\tdefault y\n'
        'config P\n\tbool\n\tprompt "later prompt"\n'
    )
    out: dict[str, dict[str, object]] = {}
    rd.parse_kconfig(text, out)
    assert out["EXT4_FS"]["prompt"] is True
    assert out["JBD2"] == {"prompt": False, "default": True, "selected_by": [["EXT4_FS", ""]]}
    assert out["FS_MBCACHE"]["selected_by"] == [["EXT4_FS", "EXT4_FS_XATTR"]]
    assert "NOT_A_SELECT" not in out
    assert out["COND"]["prompt_if"] is True and out["COND"]["default"] is True
    assert out["P"]["prompt"] is True
