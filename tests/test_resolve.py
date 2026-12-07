"""Evidence -> components -> CycloneDX: grouping, CPE provenance, the confidence scale
(ADR 0005), and a schema-valid 1.6 SBOM."""

from __future__ import annotations

import json
from typing import Any

import pytest

from firmsift.identify.catalog import default_catalog, load
from firmsift.identify.cyclonedx import SbomValidationError, build_bom, validate
from firmsift.identify.resolve import (
    CONF_AGREE,
    CONF_BANNER,
    CONF_CONFLICT,
    CONF_DB,
    CONF_NONE,
    CONF_SNAPSHOT_BANNER,
    Banner,
    assess,
    cpe22_base,
    cpe23,
    cpe_escape,
    resolve,
)
from firmsift.identify.versions import parse_version
from firmsift.schemas import Component, CpeSource, IdentifyOutput
from firmsift.schemas import VersionKind as K

FS = "image_extract/fs"
MUSL = "/lib/ld-musl-mips-sf.so.1"


def pkg(
    name: str, version: str, source: str, files: list[str] | None = None, **kw: Any
) -> dict[str, Any]:
    return {
        "manager": "opkg",
        "name": name,
        "version": version,
        "architecture": "mips_24kc",
        "source": source,
        "source_name": name,
        "license": kw.get("license"),
        "cpe_id": kw.get("cpe_id"),
        "provides": [],
        "files": files or [],
        "files_truncated": False,
    }


def hit(
    component: str, version: str, rootfs_path: str | None, example: str = "x"
) -> dict[str, Any]:
    path = f"{FS}/{rootfs_path}" if rootfs_path else "image_extract/kernel"
    return {
        "component": component,
        "version": version,
        "count": 1,
        "example": example,
        "locations": [
            {"path": path, "rootfs": FS if rootfs_path else None, "rootfs_path": rootfs_path}
        ],
    }


def evidence(
    packages: list[dict[str, Any]], hits: list[dict[str, Any]], **fs: Any
) -> IdentifyOutput:
    rootfs = {
        "path": FS,
        "os_release": {"ID": "openwrt", "VERSION_ID": "19.07.10"},
        "openwrt_release": {"DISTRIB_ID": "OpenWrt", "DISTRIB_RELEASE": "19.07.10"},
        "package_manager": "opkg",
        "apk_db": False,
        "packages": packages,
        "module_dirs": ["4.14.275"],
        "notes": [],
    } | fs
    return IdentifyOutput.model_validate(
        {
            "version": 1,
            "rootfs": [rootfs],
            "signatures": hits,
            "scanned": {"files": 1, "bytes": 1, "skipped_large": 0, "truncated": False},
        }
    )


def by_name(ev: IdentifyOutput, interpreters: tuple[str, ...] = (MUSL,)) -> dict[str, Component]:
    res = resolve(ev, interpreters, default_catalog())
    refs = [c.bom_ref for c in res.components]
    assert len(refs) == len(set(refs))
    return {c.name: c for c in res.components}


SAMPLE = [
    pkg("busybox", "1.30.1-6", "package/utils/busybox", ["bin/busybox"], license="GPL-2.0"),
    pkg("dnsmasq", "2.80-16.3", "package/network/services/dnsmasq", ["usr/sbin/dnsmasq"]),
    pkg("libc", "1.1.24-2", "package/libs/toolchain", ["lib/libc.so"]),
    pkg("libpthread", "1.1.24-2", "package/libs/toolchain"),
    pkg("libgcc1", "7.5.0-2", "package/libs/toolchain", ["lib/libgcc_s.so.1"]),
    pkg("kernel", "4.14.275-1-01989c4ef7456a1c0fa2af78df407bef", "package/kernel/linux"),
    pkg("kmod-ppp", "4.14.275-1", "package/kernel/linux", ["lib/modules/4.14.275/ppp.ko"]),
    pkg("kmod-ath", "4.14.275+4.19.237-1-1", "package/kernel/mac80211"),
    pkg("kmod-gpio-button-hotplug", "4.14.275-3", "package/kernel/gpio-button-hotplug"),
    pkg(
        "wpad-basic", "2019-08-08-ca8c2bd2-8", "package/network/services/hostapd", ["usr/sbin/wpad"]
    ),
    pkg("hostapd-common", "2019-08-08-ca8c2bd2-8", "package/network/services/hostapd"),
    pkg("iptables", "1.8.3-1", "package/network/utils/iptables"),
    pkg("libxtables12", "1.8.3-1", "package/network/utils/iptables"),
    pkg("ppp", "2.4.7.git-2019-05-25-3", "package/network/services/ppp"),
    pkg("uhttpd", "2020-10-01-3abcc891-1", "package/network/services/uhttpd"),
    pkg("luci-base", "git-22.099.58928-786ebc9-1", "feeds/luci/modules/luci-base"),
    pkg("luci-mod-network", "git-22.099.58928-786ebc9-1", "feeds/luci/modules/luci-mod-network"),
]
HITS = [
    hit("busybox", "1.30.1", "bin/busybox", "BusyBox v1.30.1"),
    hit("hostapd", "2.9", "usr/sbin/wpad"),
    hit("wpa_supplicant", "2.9", "usr/sbin/wpad"),
    hit("linux", "4.14.275", None),
]


def test_sample_like_components() -> None:
    comps = by_name(evidence(SAMPLE, HITS))
    os_ = comps["openwrt"]
    assert (os_.cpe, os_.confidence, os_.type) == (
        "cpe:2.3:o:openwrt:openwrt:19.07.10:*:*:*:*:*:*:*",
        CONF_AGREE,
        "operating-system",
    )
    assert comps["busybox"].version == "1.30.1"
    assert comps["busybox"].confidence == CONF_AGREE  # package DB + banner agree
    assert comps["busybox"].properties["firmsift:license"] == "GPL-2.0"
    assert comps["dnsmasq"].cpe == "cpe:2.3:a:thekelleys:dnsmasq:2.80:*:*:*:*:*:*:*"
    assert comps["dnsmasq"].confidence == CONF_DB
    assert (comps["musl"].version, comps["musl"].type) == ("1.1.24", "library")
    assert comps["musl"].packages == ["libc 1.1.24-2", "libpthread 1.1.24-2"]
    assert comps["gcc"].version == "7.5.0"
    linux = comps["linux"]
    assert (linux.version, linux.confidence) == ("4.14.275", CONF_AGREE)
    assert "lib/modules/4.14.275/ppp.ko" in linux.files
    assert comps["linux-backports"].version == "4.19.237"
    # One wpad package feeds both hostap components; the banner overrides the snapshot.
    for name in ("hostapd", "wpa_supplicant"):
        c = comps[name]
        assert (c.version, c.version_kind, c.confidence) == (
            "2.9",
            K.SNAPSHOT,
            CONF_SNAPSHOT_BANNER,
        )
        assert c.properties["firmsift:snapshot-commit"] == "ca8c2bd2"
    assert comps["hostapd"].packages == [
        "hostapd-common 2019-08-08-ca8c2bd2-8",
        "wpad-basic 2019-08-08-ca8c2bd2-8",
    ]
    assert comps["iptables"].packages == ["iptables 1.8.3-1", "libxtables12 1.8.3-1"]
    assert (comps["ppp"].version, comps["ppp"].version_kind) == ("2.4.7", K.BASE_SNAPSHOT)
    luci = comps["luci"]
    assert (luci.version, luci.cpe) == (None, "cpe:2.3:a:openwrt:luci:*:*:*:*:*:*:*:*")
    assert luci.confidence == CONF_NONE
    # OpenWrt's own projects have no NVD product: kept, version-less, no CPE.
    uhttpd = comps["uhttpd"]
    assert (uhttpd.cpe, uhttpd.cpe_source, uhttpd.version) == (None, CpeSource.NONE, None)
    gpio = comps["gpio-button-hotplug"]
    assert (gpio.type, gpio.version) == ("device-driver", None)
    assert comps["busybox"].purl == "pkg:generic/busybox@1.30.1?distro=openwrt-19.07.10"


def test_summary_counts() -> None:
    res = resolve(evidence(SAMPLE, HITS), (MUSL,), default_catalog())
    s = res.summary
    assert s["components"] == len(res.components)
    assert s["unmapped"] == sum(1 for c in res.components if c.cpe is None)
    assert (
        s["confidence"]["high"] + s["confidence"]["medium"] + s["confidence"]["low"]
        == s["components"]
    )
    assert s["coverage_gaps"] == []


def test_libc_needs_the_matching_interpreter() -> None:
    comps = by_name(evidence(SAMPLE, HITS), interpreters=("/lib/ld-uClibc.so.0",))
    assert "musl" not in comps
    assert comps["uclibc-ng"].version == "1.1.24"
    comps = by_name(evidence(SAMPLE, HITS), interpreters=())
    assert "musl" not in comps
    assert "toolchain" in comps  # unmapped, but not dropped


def test_control_cpe_wins_and_disagreement_is_recorded() -> None:
    packages = [
        pkg(
            "dnsmasq",
            "2.93-r1",
            "feeds/base/network/services/dnsmasq",
            cpe_id="cpe:/a:thekelleys:dnsmasq",
        ),
        pkg(
            "wpad-basic-mbedtls",
            "2024.09.15~5ace39b0-r3",
            "feeds/base/network/services/hostapd",
            cpe_id="cpe:/a:w1.fi:hostapd",
        ),
        pkg(
            "jansson4",
            "2.14-r3",
            "feeds/base/libs/jansson",
            cpe_id="cpe:/a:jansson_project:jansson",
        ),
        pkg("foo", "1.0-r1", "feeds/base/utils/foo", cpe_id="cpe:/a:foo_project:foo"),
    ]
    comps = by_name(evidence(packages, [hit("wpa_supplicant", "2.12-devel", None)]))
    assert comps["dnsmasq"].cpe_source is CpeSource.CONTROL
    assert comps["hostapd"].cpe_source is CpeSource.CONTROL
    wpa = comps["wpa_supplicant"]
    assert wpa.cpe_source is CpeSource.CATALOG
    assert wpa.properties["firmsift:control-cpe"] == "a:w1.fi:hostapd"
    foo = comps["foo"]  # not in the catalog: the firmware's own CPE-ID is used
    assert (foo.cpe, foo.cpe_source) == (
        "cpe:2.3:a:foo_project:foo:1.0:*:*:*:*:*:*:*",
        CpeSource.CONTROL,
    )


def test_banner_must_come_from_the_components_own_files() -> None:
    packages = [pkg("busybox", "1.30.1-6", "package/utils/busybox", ["bin/busybox"])]
    comps = by_name(evidence(packages, [hit("busybox", "1.29.0", "usr/bin/other")]))
    assert comps["busybox"].confidence == CONF_DB  # a stray banner elsewhere is ignored


def test_version_conflict() -> None:
    packages = [pkg("busybox", "1.30.1-6", "package/utils/busybox", ["bin/busybox"])]
    comps = by_name(evidence(packages, [hit("busybox", "1.31.0", "bin/busybox")]))
    bb = comps["busybox"]
    assert (bb.version, bb.confidence) == ("1.30.1", CONF_CONFLICT)
    assert bb.properties["firmsift:version-conflict"] == "banner 1.31.0 vs package 1.30.1"


def test_banner_only_components_without_package_db() -> None:
    ev = evidence(
        [],
        [
            hit("busybox", "1.24.1", "bin/busybox"),
            hit("linux", "3.10.14", None),
            hit("gcc", "4.8.3", "bin/busybox"),
        ],
        os_release=None,
        openwrt_release=None,
        package_manager=None,
        module_dirs=[],
    )
    res = resolve(ev, (), default_catalog())
    comps = {c.name: c for c in res.components}
    assert set(comps) == {"busybox", "linux"}  # gcc may not stand alone
    assert (comps["busybox"].version, comps["busybox"].confidence) == ("1.24.1", CONF_BANNER)
    assert comps["busybox"].files == ["bin/busybox"]
    assert comps["linux"].cpe == "cpe:2.3:o:linux:linux_kernel:3.10.14:*:*:*:*:*:*:*"
    assert any("no supported package database" in g for g in res.summary["coverage_gaps"])


@pytest.mark.parametrize(
    ("db", "banners", "expected"),
    [
        ("1.0-1", [], ("1.0", CONF_DB)),
        ("1.0-1", ["1.0"], ("1.0", CONF_AGREE)),
        ("1.0-1", ["1.1"], ("1.0", CONF_CONFLICT)),
        ("2019-08-08-ca8c2bd2-8", ["2.9"], ("2.9", CONF_SNAPSHOT_BANNER)),
        ("2019-08-08-ca8c2bd2-8", [], (None, CONF_NONE)),
        ("2019-08-08-ca8c2bd2-8", ["2.9", "2.10"], (None, CONF_NONE)),
        (None, ["3.0"], ("3.0", CONF_BANNER)),
        (None, [], (None, CONF_NONE)),
    ],
)
def test_confidence_scale(
    db: str | None, banners: list[str], expected: tuple[str | None, float]
) -> None:
    result = assess(
        parse_version(db) if db else None, [Banner(v, "binary-analysis", "x") for v in banners]
    )
    assert (result.version, result.confidence) == expected


def test_cpe_helpers() -> None:
    assert cpe22_base("cpe:/a:thekelleys:dnsmasq") == "a:thekelleys:dnsmasq"
    assert cpe22_base("cpe:/o:linux:linux_kernel") == "o:linux:linux_kernel"
    assert cpe22_base("cpe:/a:bad vendor:x") is None
    assert cpe22_base("garbage") is None
    assert cpe_escape("2.12-devel") == "2.12-devel"
    assert cpe_escape("1.0+git~x") == "1.0\\+git\\~x"
    assert cpe23("a:lua:lua", None) == "cpe:2.3:a:lua:lua:*:*:*:*:*:*:*:*"


def test_catalog_loads_and_rejects_bad_cpes(tmp_path: Any) -> None:
    cat = default_catalog()
    assert cat.meta.nvd_checked
    assert all(e.cpe is None or e.cpe.count(":") == 2 for e in cat.component)
    bad = tmp_path / "c.toml"
    bad.write_text('[meta]\nnvd_checked="x"\n[[component]]\nname="a"\ncpe="a:b"\n')
    with pytest.raises(ValueError, match="bad CPE"):
        load(bad)


# --- CycloneDX ---------------------------------------------------------------------------

SHA = "2631b76f02d610607f9f37b4d005640280234c9f9bfea510c214da8d82cb2460"


def make_bom() -> dict[str, Any]:
    res = resolve(evidence(SAMPLE, HITS), (MUSL,), default_catalog())
    return build_bom(
        image_name="openwrt-19.07.10-test.bin",
        image_sha256=SHA,
        image_version="19.07.10",
        components=res.components,
        summary=res.summary,
    )


def test_bom_is_valid_cyclonedx_16() -> None:
    bom = make_bom()
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.6"
    validate(json.dumps(bom))  # raises if invalid


def test_bom_content() -> None:
    bom = make_bom()
    meta = bom["metadata"]["component"]
    assert meta["type"] == "firmware"
    assert meta["hashes"] == [{"alg": "SHA-256", "content": SHA}]
    comps = {c["name"]: c for c in bom["components"]}
    bb = comps["busybox"]
    assert bb["cpe"] == "cpe:2.3:a:busybox:busybox:1.30.1:*:*:*:*:*:*:*"
    assert bb["purl"] == "pkg:generic/busybox@1.30.1?distro=openwrt-19.07.10"
    (identity,) = bb["evidence"]["identity"]
    assert identity["field"] == "version"
    assert identity["confidence"] == 1.0
    assert {m["technique"] for m in identity["methods"]} == {"manifest-analysis", "binary-analysis"}
    assert bb["evidence"]["occurrences"] == [
        {"bom-ref": f"{bb['bom-ref']}#file-0000", "location": "/bin/busybox"}
    ]
    props = {(p["name"], p["value"]) for p in bb["properties"]}
    assert ("firmsift:cpe-source", "catalog") in props
    assert ("firmsift:package", "busybox 1.30.1-6") in props
    assert comps["openwrt"]["type"] == "operating-system"
    assert comps["linux-backports"]["type"] == "device-driver"
    # The image depends on every component (a flat graph).
    (root,) = [d for d in bom["dependencies"] if d["ref"] == "firmware-image"]
    assert len(root["dependsOn"]) == len(bom["components"])


def test_serial_is_deterministic() -> None:
    assert make_bom()["serialNumber"] == make_bom()["serialNumber"]


def test_occurrences_are_deterministic() -> None:
    files = [f"etc/f{i:02d}" for i in range(30)]
    packages = [pkg("dnsmasq", "2.80-16.3", "package/network/services/dnsmasq", files)]
    res = resolve(evidence(packages, []), (MUSL,), default_catalog())

    def occurrences() -> list[str]:
        bom = build_bom(
            image_name="x.bin",
            image_sha256=SHA,
            image_version=None,
            components=res.components,
            summary=res.summary,
        )
        (dns,) = [c for c in bom["components"] if c["name"] == "dnsmasq"]
        return [o["location"] for o in dns["evidence"]["occurrences"]]

    # Random per-occurrence bom-refs used to shuffle these between runs.
    assert occurrences() == occurrences() == [f"/{f}" for f in files]


def test_invalid_document_is_rejected() -> None:
    bom = make_bom()
    bom["components"][0]["type"] = "not-a-type"
    with pytest.raises(SbomValidationError):
        validate(json.dumps(bom))


def test_openwrt_derivative_is_identified_as_openwrt() -> None:
    # IoTGoat-style: os-release rebranded, openwrt_release still OpenWrt's own
    ev = evidence(
        [],
        [],
        os_release={"ID": "iotgoat", "NAME": "IoTGoat", "VERSION": "v1.0"},
        openwrt_release={"DISTRIB_ID": "OpenWrt", "DISTRIB_RELEASE": "18.06.2"},
    )
    comps = {c.name: c for c in resolve(ev, (), default_catalog()).components}
    owrt = comps["openwrt"]
    assert owrt.version == "18.06.2"
    assert owrt.cpe is not None and owrt.cpe.startswith("cpe:2.3:o:openwrt:openwrt:18.06.2")
    assert owrt.properties["firmsift:derivative"] == "IoTGoat v1.0"
