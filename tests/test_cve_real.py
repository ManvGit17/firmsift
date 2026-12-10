"""Hand-checked CVEs against the real NVD snapshot (``make nvd-sync``).

Each CVE below was confirmed against NVD before it was asserted (docs/cve-matching.md).
No Postgres or Docker: the components are built here with the versions identification identified
for OpenWrt 19.07.10 and 24.10.8. Without a snapshot these tests skip (CI does not download
250 MB of feeds); ``FIRMSIFT_REQUIRE_NVD=1`` turns a missing snapshot into a failure.
"""

from __future__ import annotations

import os
from collections.abc import Iterator

import pytest

from firmsift.config import Settings
from firmsift.cve.feeds import current_snapshot
from firmsift.cve.match import match_components
from firmsift.cve.store import Snapshot
from firmsift.schemas import Component, CpeSource, MatchKind, VersionKind

pytestmark = pytest.mark.nvd


@pytest.fixture(scope="module")
def snapshot() -> Iterator[Snapshot]:
    path = current_snapshot(Settings().nvd_dir)
    if path is None:
        reason = "no NVD snapshot; run `make nvd-sync`"
        if os.environ.get("FIRMSIFT_REQUIRE_NVD") == "1":
            pytest.fail(reason)
        pytest.skip(reason)
    with Snapshot(path) as snap:
        yield snap


def comp(name: str, cpe: str) -> Component:
    version = cpe.split(":")[3]
    return Component(
        bom_ref=name,
        name=name,
        version=None if version == "*" else version,
        version_kind=VersionKind.UNKNOWN if version == "*" else VersionKind.RELEASE,
        type="application",
        cpe=f"cpe:2.3:{cpe}:*:*:*:*:*:*:*",
        cpe_source=CpeSource.CATALOG,
        purl=None,
        confidence=0.9,
        methods=[],
        packages=[],
        files=[],
        properties={},
    )


def matched(snapshot: Snapshot, *components: Component) -> dict[tuple[str, str], MatchKind]:
    return {(m.component, m.cve_id): m.match_kind for m in match_components(components, snapshot)}


def test_openwrt_19_07_handcheck(snapshot: Snapshot) -> None:
    got = matched(
        snapshot,
        comp("dnsmasq", "a:thekelleys:dnsmasq:2.80"),
        comp("busybox", "a:busybox:busybox:1.30.1"),
        comp("hostapd", "a:w1.fi:hostapd:2.9"),
        comp("wpa_supplicant", "a:w1.fi:wpa_supplicant:2.9"),
        comp("dropbear", "a:dropbear_ssh_project:dropbear_ssh:2019.78"),
        comp("luci", "a:openwrt:luci:*"),
    )
    must = {
        # DNSpooq, fixed in dnsmasq 2.83
        **{("dnsmasq", f"CVE-2020-{n}"): MatchKind.IN_RANGE for n in range(25681, 25688)},
        # BusyBox awk/hush/ash bugs fixed in 1.34.0
        **{("busybox", f"CVE-2021-{n}"): MatchKind.IN_RANGE for n in (42374, 42376, 42378, 42386)},
        # hostapd/wpa_supplicant SAE side channels and the P2P overflow, fixed in 2.10
        ("hostapd", "CVE-2022-23303"): MatchKind.IN_RANGE,
        ("hostapd", "CVE-2022-23304"): MatchKind.IN_RANGE,
        ("wpa_supplicant", "CVE-2021-27803"): MatchKind.IN_RANGE,
        # Dropbear's scp path issue, fixed in 2020.79
        ("dropbear", "CVE-2020-36254"): MatchKind.IN_RANGE,
    }
    for key, kind in must.items():
        assert got.get(key) is kind, key
    # NVD lists these for the product, but they were fixed before these versions.
    assert "CVE-2017-14491" in snapshot.candidates("a", "thekelleys", "dnsmasq")
    assert ("dnsmasq", "CVE-2017-14491") not in got  # fixed in 2.78
    assert "CVE-2016-7406" in snapshot.candidates("a", "dropbear_ssh_project", "dropbear_ssh")
    assert ("dropbear", "CVE-2016-7406") not in got  # fixed in 2016.74
    # LuCI has no version: every LuCI CVE is "needs review", none "affected".
    luci = {kind for (name, _), kind in got.items() if name == "luci"}
    assert luci == {MatchKind.VERSION_UNKNOWN}


def test_openwrt_24_10_has_the_fixes(snapshot: Snapshot) -> None:
    got = matched(
        snapshot,
        comp("dnsmasq", "a:thekelleys:dnsmasq:2.93"),
        comp("busybox", "a:busybox:busybox:1.36.1"),
        comp("dropbear", "a:dropbear_ssh_project:dropbear_ssh:2024.86"),
    )
    for key in (
        ("dnsmasq", "CVE-2020-25681"),
        ("busybox", "CVE-2021-42386"),
        ("dropbear", "CVE-2020-36254"),
    ):
        assert key not in got, key
