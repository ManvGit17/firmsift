"""Configuration evaluation and match kinds (firmsift/cve/match.py), on synthetic NVD data."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from nvdfix import config, cpe_match, cve, make_snapshot, node

from firmsift.cve.match import check_version, match_components, parse_cpe, summarise, targets
from firmsift.cve.store import Snapshot
from firmsift.schemas import Component, CpeSource, CveMatch, MatchKind, VersionKind

DNSMASQ = "cpe:2.3:a:thekelleys:dnsmasq:*:*:*:*:*:*:*:*"
HOSTAPD = "cpe:2.3:a:w1.fi:hostapd:*:*:*:*:*:*:*:*"
ROUTER = "cpe:2.3:h:tp-link:archer_c7:2.0:*:*:*:*:*:*:*"


def component(name: str, cpe: str | None, version: str | None = None) -> Component:
    return Component(
        bom_ref=f"component-{name}",
        name=name,
        version=version,
        version_kind=VersionKind.RELEASE if version else VersionKind.UNKNOWN,
        type="application",
        cpe=cpe,
        cpe_source=CpeSource.CATALOG if cpe else CpeSource.NONE,
        purl=None,
        confidence=0.9,
        methods=[],
        packages=[],
        files=[],
        properties={},
    )


def dnsmasq(version: str = "2.80") -> Component:
    return component("dnsmasq", f"cpe:2.3:a:thekelleys:dnsmasq:{version}:*:*:*:*:*:*:*", version)


def run(tmp_path: Path, cves: list[dict[str, Any]], comps: list[Component]) -> list[CveMatch]:
    info = make_snapshot(tmp_path / "nvd", {2021: cves})
    with Snapshot(info.path) as snap:
        return match_components(comps, snap)


def kinds(matches: list[CveMatch]) -> dict[tuple[str, str], MatchKind]:
    return {(m.component, m.cve_id): m.match_kind for m in matches}


@pytest.mark.parametrize(
    ("bounds", "expected"),
    [
        ({"versionEndExcluding": "2.83"}, MatchKind.IN_RANGE),
        ({"versionEndExcluding": "2.80"}, None),
        ({"versionEndIncluding": "2.80"}, MatchKind.IN_RANGE),
        ({"versionEndExcluding": "2.78"}, None),
        ({"versionStartIncluding": "2.80", "versionEndExcluding": "2.90"}, MatchKind.IN_RANGE),
        ({"versionStartExcluding": "2.80", "versionEndExcluding": "2.90"}, None),
        ({"versionStartIncluding": "2.81"}, None),
        ({"versionEndExcluding": "20240101"}, MatchKind.UNDETERMINED),  # different schemes
        ({}, MatchKind.ALL_VERSIONS),
    ],
)
def test_range_bounds(bounds: dict[str, str], expected: MatchKind | None) -> None:
    criteria = parse_cpe(DNSMASQ)
    assert criteria is not None
    assert check_version("2.80", criteria, cpe_match(DNSMASQ) | bounds) == expected


@pytest.mark.parametrize(
    ("criteria", "expected"),
    [
        ("cpe:2.3:a:thekelleys:dnsmasq:2.80:*:*:*:*:*:*:*", MatchKind.EXACT),
        ("cpe:2.3:a:thekelleys:dnsmasq:2.81:*:*:*:*:*:*:*", None),
        ("cpe:2.3:a:thekelleys:dnsmasq:2.80:-:*:*:*:*:*:*", MatchKind.EXACT),
        ("cpe:2.3:a:thekelleys:dnsmasq:2.80:rc1:*:*:*:*:*:*", MatchKind.UNDETERMINED),
        ("cpe:2.3:a:thekelleys:dnsmasq:-:*:*:*:*:*:*:*", MatchKind.UNDETERMINED),
        ("cpe:2.3:a:thekelleys:dnsmasq:*:beta:*:*:*:*:*:*", MatchKind.UNDETERMINED),
    ],
)
def test_single_version_criteria(criteria: str, expected: MatchKind | None) -> None:
    parsed = parse_cpe(criteria)
    assert parsed is not None
    assert check_version("2.80", parsed, cpe_match(criteria)) == expected


def test_no_component_version_is_never_affected_by_default() -> None:
    parsed = parse_cpe(DNSMASQ)
    assert parsed is not None
    match = cpe_match(DNSMASQ, versionEndExcluding="2.83")
    assert check_version(None, parsed, match) is MatchKind.VERSION_UNKNOWN


def test_parse_cpe_handles_escapes() -> None:
    parsed = parse_cpe(r"cpe:2.3:a:vendor\:x:prod:1.0\-rc1:*:*:*:*:*:*:*")
    assert parsed is not None
    assert parsed.vendor == r"vendor\:x"
    assert parsed.version == "1.0-rc1"
    assert parse_cpe("cpe:/a:thekelleys:dnsmasq:2.80") is None  # CPE 2.2 is not matched


def test_snapshot_matching(tmp_path: Path) -> None:
    cves = [
        cve("CVE-2021-0001", config(node(cpe_match(DNSMASQ, versionEndExcluding="2.83")))),
        cve("CVE-2021-0002", config(node(cpe_match(DNSMASQ, versionEndExcluding="2.78")))),
        # an application on a platform: the hardware node is assumed
        cve(
            "CVE-2021-0003",
            config(
                node(cpe_match(HOSTAPD, versionEndExcluding="2.10")),
                node(cpe_match(ROUTER, vulnerable=False)),
                op="AND",
            ),
        ),
        # two vulnerable products that must both be present
        cve(
            "CVE-2021-0004",
            config(
                node(cpe_match(DNSMASQ)),
                node(cpe_match("cpe:2.3:a:other:thing:*:*:*:*:*:*:*:*")),
                op="AND",
            ),
        ),
        # negate nodes are assumed satisfied
        cve(
            "CVE-2021-0005",
            config(
                node(cpe_match(HOSTAPD, versionStartIncluding="2.0")),
                node(cpe_match(ROUTER, vulnerable=False), negate=True),
                op="AND",
            ),
        ),
        # two configurations: the stronger kind wins
        cve(
            "CVE-2021-0006",
            config(node(cpe_match(DNSMASQ))),
            config(node(cpe_match("cpe:2.3:a:thekelleys:dnsmasq:2.80:*:*:*:*:*:*:*"))),
        ),
        cve("CVE-2021-0007", config(node(cpe_match(DNSMASQ))), status="Rejected"),
        cve("CVE-2021-0008"),  # no configurations (NVD backlog)
        cve("CVE-2021-0009", config(node(cpe_match("cpe:2.3:a:openwrt:luci:*:*:*:*:*:*:*:*")))),
    ]
    comps = [
        dnsmasq(),
        component("hostapd", "cpe:2.3:a:w1.fi:hostapd:2.9:*:*:*:*:*:*:*", "2.9"),
        component("luci", "cpe:2.3:a:openwrt:luci:*:*:*:*:*:*:*:*"),
        component("unmapped", None),
    ]
    matches = run(tmp_path, cves, comps)
    assert kinds(matches) == {
        ("dnsmasq", "CVE-2021-0001"): MatchKind.IN_RANGE,
        ("dnsmasq", "CVE-2021-0006"): MatchKind.EXACT,
        ("hostapd", "CVE-2021-0003"): MatchKind.IN_RANGE,
        ("hostapd", "CVE-2021-0005"): MatchKind.IN_RANGE,
        ("luci", "CVE-2021-0009"): MatchKind.VERSION_UNKNOWN,
    }
    by_id = {m.cve_id: m for m in matches}
    assert by_id["CVE-2021-0003"].platform_assumed
    assert by_id["CVE-2021-0005"].platform_assumed
    assert not by_id["CVE-2021-0001"].platform_assumed
    assert by_id["CVE-2021-0001"].version_range == "<2.83"
    assert by_id["CVE-2021-0001"].cvss_score == 7.5
    assert by_id["CVE-2021-0001"].severity == "HIGH"
    assert by_id["CVE-2021-0001"].cvss_version == "3.1"
    assert [(m.bom_ref, m.cve_id) for m in matches] == sorted(
        (m.bom_ref, m.cve_id) for m in matches
    )

    # With the second product present, CVE-2021-0004 matches both.
    thing = component("thing", "cpe:2.3:a:other:thing:1.0:*:*:*:*:*:*:*", "1.0")
    both = run(tmp_path / "again", cves, [*comps, thing])
    assert kinds(both)[("dnsmasq", "CVE-2021-0004")] is MatchKind.ALL_VERSIONS
    assert kinds(both)[("thing", "CVE-2021-0004")] is MatchKind.ALL_VERSIONS


def test_summary_counts(tmp_path: Path) -> None:
    cves = [
        cve("CVE-2021-0001", config(node(cpe_match(DNSMASQ, versionEndExcluding="2.83")))),
        cve("CVE-2021-0002", config(node(cpe_match(DNSMASQ))), score=5.3, severity="MEDIUM"),
        cve("CVE-2021-0003"),
    ]
    info = make_snapshot(tmp_path / "nvd", {2021: cves})
    comps = [dnsmasq(), component("unmapped", None)]
    with Snapshot(info.path) as snap:
        matches = match_components(comps, snap)
        summary = summarise(matches, snap, len(targets(comps)))
    assert summary["snapshot"] == info.id
    assert summary["components_matched"] == 1
    assert summary["pairs"] == 2
    assert summary["version_matched_pairs"] == 1
    assert summary["by_kind"] == {"all_versions": 1, "in_range": 1}
    assert summary["version_matched_by_severity"] == {"HIGH": 1}
    assert summary["per_component"] == {"dnsmasq": {"all_versions": 1, "in_range": 1}}
    assert summary["nvd_no_configurations"] == 1


def test_matching_is_deterministic(tmp_path: Path) -> None:
    cves = [
        cve(f"CVE-2021-{i:04d}", config(node(cpe_match(DNSMASQ, versionEndExcluding="2.90"))))
        for i in range(40, 0, -1)
    ]
    first = run(tmp_path / "a", cves, [dnsmasq()])
    rebuilt = run(tmp_path / "b", cves, [dnsmasq()])
    assert [m.model_dump() for m in first] == [m.model_dump() for m in rebuilt]  # same id too
    # Feed order changes the feed's hash, hence the snapshot id, but not the matches.
    reordered = run(tmp_path / "c", list(reversed(cves)), [dnsmasq()])
    assert reordered[0].snapshot_id != first[0].snapshot_id
    strip = [m.model_dump(exclude={"snapshot_id"}) for m in reordered]
    assert strip == [m.model_dump(exclude={"snapshot_id"}) for m in first]
    assert len(first) == 40
