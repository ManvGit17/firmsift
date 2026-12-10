"""evaluation baselines and metrics (ADR 0009): Grype parsing, EMBA-style S26/S118, scores."""

import json

import pytest

from firmsift.evaluation import baselines, metrics


def test_parse_grype_takes_cves_and_related_ids() -> None:
    doc = {
        "matches": [
            {
                "vulnerability": {"id": "CVE-2021-42374"},
                "artifact": {"name": "busybox", "version": "1.30.1"},
            },
            {
                "vulnerability": {"id": "GHSA-xxxx"},
                "relatedVulnerabilities": [{"id": "CVE-2020-12345"}],
                "artifact": {"name": "x", "version": "1"},
            },
        ],
        "descriptor": {
            "db": {"status": {"built": "2026-12-05T00:21:50Z", "schemaVersion": "v6.1.10"}}
        },
    }
    r = baselines.parse_grype(json.dumps(doc))
    assert r.cves == {"CVE-2020-12345": ["x 1"], "CVE-2021-42374": ["busybox 1.30.1"]}
    assert (r.db_built, r.db_schema, r.matches) == ("2026-12-05T00:21:50Z", "v6.1.10", 2)


def test_s26_paths_follow_embas_token_rules() -> None:
    # EMBA greps the raw token for `\.[chS]$` before stripping punctuation, so a path
    # followed by a comma or a full stop is not taken.
    desc = "In net/ipv4/tcp.c and fs/jfs/jfs_imap.c, a bug in super.c affects foo.h"
    assert baselines.s26_paths(desc) == ["net/ipv4/tcp.c", "super.c", "foo.h"]
    assert baselines.s26_paths("see drivers/x.c.") == []


TREE = frozenset({"net/ipv4/tcp.c", "fs/ext4/super.c", "fs/jfs/super.c", "arch/arm/mm/fault.c"})
EXPORTS = {"net/ipv4/tcp.c": {"tcp_sendmsg"}, "fs/ext4/super.c": {"ext4_x"}}


def s26(desc: str, symbols: frozenset[str]) -> baselines.S26Result:
    return baselines.s26(desc, TREE, baselines.basename_index(TREE), EXPORTS, symbols, "mips")


def test_s26_verifies_by_exported_symbol() -> None:
    assert s26("bug in net/ipv4/tcp.c here", frozenset({"tcp_sendmsg"})).verified
    r = s26("bug in net/ipv4/tcp.c here", frozenset())
    assert not r.verified and not r.emba_negative  # in the tree, just not verified
    # a bare file name is looked up by name: both super.c files are candidates
    assert s26("bug in super.c here", frozenset({"ext4_x"})).verified


def test_s26_negatives_are_missing_paths_and_other_arches() -> None:
    assert s26("bug in drivers/gpu/drm/xe/xe_bb.c here", frozenset()).emba_negative
    assert s26("bug in arch/arm/mm/fault.c here", frozenset()).emba_negative
    assert not s26("no path at all", frozenset()).emba_negative


def test_s118_matches_applets_between_spaces() -> None:
    applets = ["awk", "which", "sh", "tar"]
    desc = "A use-after-free in Busybox's awk applet leads to denial of service"
    assert baselines.s118_verified(desc, applets) == ["awk"]
    # the hush CVE names hush; sh is in the table but not named, so S118 can't verify it
    assert baselines.s118_verified("A use-after-free in Busybox's hush applet", applets) == []
    assert baselines.s118_verified("tools such as find, which and xargs", applets) == []


def test_emba_decisions_pass_other_components_through() -> None:
    d = baselines.emba_decisions(
        {"CVE-1": {"dnsmasq"}, "CVE-2": {"busybox"}},
        {"CVE-2": "in the awk applet"},
        kernel=None,
        applets=["awk"],
    )
    assert d["CVE-1"].verified and not d["CVE-1"].negative
    assert d["CVE-2"].verified


def test_wilson_interval() -> None:
    lo, hi = metrics.wilson(95, 100) or (0.0, 0.0)
    assert lo == pytest.approx(0.8882, abs=1e-3) and hi == pytest.approx(0.9785, abs=1e-3)
    assert metrics.wilson(0, 0) is None


def test_score_counts_recall_fp_removed_and_precision() -> None:
    labels = {
        "P1": "positive",
        "P2": "positive",
        "N1": "negative",
        "N2": "negative",
        "S1": "shipped_other",
        "U1": "unknown",
    }
    s = metrics.sets_from_labels(labels, userland={"S1"})
    r = metrics.score({"P1", "N1", "S1", "U1", "OUT"}, s)
    assert r["recall"]["kept"] == 1 and r["recall"]["of"] == 2
    assert r["fp_removed"] == {"removed": 1, "of": 2, "share": 0.5}
    assert r["precision"]["shipped"] == 2 and r["precision"]["of"] == 3
    assert r["findings_outside_universe"] == 1
    assert r["misses"] == ["P2"]
    assert r["userland_reduction"] == 0.0
    total = metrics.add_scores([r, r])
    assert total["recall"]["of"] == 4 and total["misses"] == 2


def test_confusion() -> None:
    c = metrics.confusion(
        {"A": "downgraded:not_built", "B": "kept:present"}, {"A": "negative", "B": "positive"}
    )
    assert c == {"downgraded:not_built": {"negative": 1}, "kept:present": {"positive": 1}}
