"""The kernel tier on the crafted Kbuild tree of ``test_kbuild`` (ADR 0008)."""

from __future__ import annotations

from typing import Any

import pytest
from test_kbuild import CONFIG, FILES, TREE

from firmsift.reachability.kbuild import Config, Kbuild
from firmsift.reachability.kernel import (
    KernelTier,
    build_tier,
    cna_status,
    config_order,
    shipped_modules,
    validate_exports,
)

BACKPORTS_TREE = {
    "Makefile.kernel": "obj-y += net/mac80211/ drivers/net/wireless/\n",
    "net/mac80211/Makefile": "obj-$(CONFIG_MAC80211) += mac80211.o\nmac80211-y := main.o rx.o\n",
    "drivers/net/wireless/Makefile": "obj-$(CONFIG_ATH9K) += ath9k.o\nath9k-y := ath9k_main.o\n",
}
BACKPORTS_FILES = {
    "net/mac80211/main.c",
    "net/mac80211/rx.c",
    "drivers/net/wireless/ath9k_main.c",
    "net/mac80211/sta_info.h",
}


def tier(modules: set[str] = frozenset(), **over: Any) -> KernelTier:  # type: ignore[assignment]
    linux = Kbuild(TREE, FILES, Config(CONFIG), arch="mips")
    backports = Kbuild(BACKPORTS_TREE, BACKPORTS_FILES, Config({}), arch="mips")
    base: dict[str, Any] = {
        "linux_version": "4.14.275",
        "linux": linux,
        "backports_version": "4.19.237",
        "backports": backports,
        "modules": frozenset(modules),
    }
    return KernelTier(**(base | over))


def record(*files: str, **over: Any) -> dict[str, Any]:
    return {"files": list(files), "versions": [], "default_status": "affected"} | over


def test_config_n_is_not_built() -> None:
    v = tier().judge("linux", record("fs/ext4/acl.c"))
    assert (v["verdict"], v["tier"], v["confidence"]) == ("not_built", 1, "high")
    assert "CONFIG_EXT4_FS_POSIX_ACL" in v["evidence"]["files"][0]["config"]


def test_module_decided_by_shipped_ko() -> None:
    v = tier().judge("linux", record("drivers/net/tun.c"))
    assert v["verdict"] == "not_built"
    assert "built only as tun.ko" in v["evidence"]["files"][0]["reason"]
    shipped = tier(modules={"tun"}).judge("linux", record("drivers/net/tun.c"))
    assert (shipped["verdict"], shipped["tier"]) == ("present", 4)


def test_other_arch_and_tools_are_not_built() -> None:
    v = tier().judge("linux", record("arch/x86/kernel/setup.c", "tools/perf/x.c"))
    assert v["verdict"] == "not_built"
    reasons = [f["reason"] for f in v["evidence"]["files"]]
    assert "other architecture (arch/x86)" in reasons and "tools/ is not compiled" in reasons[1]


def test_one_built_file_keeps_the_cve() -> None:
    v = tier().judge("linux", record("fs/ext4/acl.c", "fs/ext4/inode.c"))
    assert v["verdict"] == "present"


@pytest.mark.parametrize(
    ("files", "why"),
    [
        (("fs/ext4/ext4.h",), ".h file"),  # a header may be in any built file
        (("fs/mystery.c",), "CONFIG_UNMENTIONED"),  # a symbol the config doesn't mention
        (("drivers/opaque/o.c",), ""),  # a Makefile FirmSift can't evaluate
        (("fs/ext4/acl.c", "fs/ext4/ext4.h"), ".h file"),  # not *every* file is ruled out
    ],
)
def test_undecidable_files_keep_the_cve(files: tuple[str, ...], why: str) -> None:
    v = tier().judge("linux", record(*files))
    assert v["verdict"] == "undecided" and "tier" not in v
    assert why in str(v["evidence"])


def test_no_record_is_undecided() -> None:
    entries: list[dict[str, Any] | None] = [None, {"files": []}]
    for entry in entries:
        v = tier().judge("linux", entry)
        assert (v["verdict"], v["fix_source"]) == ("undecided", "none")


def test_missing_file_needs_the_cna_to_say_unaffected() -> None:
    unaffected = record(
        "net/new/feature.c",
        versions=[{"version": "5.10", "status": "affected"}],
        default_status="unaffected",
    )
    v = tier().judge("linux", unaffected)
    assert (v["verdict"], v["tier"]) == ("absent", 2)
    assert v["evidence"]["cna_status"] == "unaffected"
    affected = record("net/new/feature.c", versions=[{"version": "4.4", "status": "affected"}])
    assert tier().judge("linux", affected)["verdict"] == "undecided"
    added = tier(linux_added=frozenset({"net/new/feature.c"})).judge("linux", unaffected)
    assert added["verdict"] == "undecided"  # an OpenWrt patch adds it


def test_cna_status_ranges() -> None:
    entry = {
        "versions": [
            {"version": "4.14", "status": "affected"},
            {"version": "0", "lessThan": "4.14", "status": "unaffected"},
            {"version": "4.14.200", "lessThanOrEqual": "4.14.*", "status": "unaffected"},
            {"version": "5.4.10", "lessThanOrEqual": "5.4.*", "status": "unaffected"},
        ],
        "default_status": "affected",
    }
    assert cna_status(entry, "4.9.1") == "unaffected"
    assert cna_status(entry, "4.14.100") == "affected"
    assert cna_status(entry, "4.14.275") == "unaffected"
    assert cna_status(entry, "5.4.2") == "affected"  # from 4.14 on, below the 5.4 fix
    assert cna_status({"versions": []}, "4.14.1") == "unknown"
    assert cna_status(entry, "not-a-version") == "unknown"


def test_backports() -> None:
    t = tier(modules={"mac80211"})
    # The fix is in the kernel's own copy of a file backports doesn't carry.
    v = t.judge("linux-backports", record("fs/ext4/inode.c"))
    assert v["verdict"] == "not_built" and "cna_status" not in v["evidence"]
    assert t.judge("linux-backports", record("net/mac80211/rx.c"))["verdict"] == "present"
    ath = t.judge("linux-backports", record("drivers/net/wireless/ath9k_main.c"))
    assert ath["verdict"] == "not_built"
    assert t.judge("linux-backports", record("net/mac80211/sta_info.h"))["verdict"] == "undecided"


def test_without_reference_data_everything_is_undecided() -> None:
    t = build_tier(None, None, None, [])
    assert t.limits and "make refdata" in t.limits[0]
    assert t.judge("linux", record("fs/ext4/acl.c"))["verdict"] == "undecided"


def test_helpers() -> None:
    assert shipped_modules(["lib/modules/4.14/nf-nat.ko", "lib/x.so"]) == {"nf_nat"}
    order = config_order(
        [
            "target/linux/ath79/generic/config-default",
            "target/linux/ath79/config-4.14",
            "target/linux/generic/config-4.14",
        ],
        "ath79",
    )
    assert order[0].startswith("target/linux/generic/") and order[-1].endswith("config-default")


def test_validate_exports() -> None:
    exports = {
        "ext4_inode_sym": ["fs/ext4/inode.c"],  # built in, seen
        "acl_sym": ["fs/ext4/acl.c"],  # not built, not seen
        "tun_sym": ["drivers/net/tun.c"],  # module not shipped, but seen: disagreement
        "shared": ["fs/open.c", "fs/ext4/inode.c"],  # more than one file: ignored
        "open_sym": ["fs/open.c"],  # built in, not seen: disagreement
    }
    out = validate_exports(tier(), exports, ["ext4_inode_sym", "tun_sym", "shared"])
    assert out["counts"] == {
        "built_in": {"seen": 1, "not_seen": 1},
        "not_built": {"seen": 1, "not_seen": 1},
    }
    assert out["agreement"] == 0.5
    assert {d["path"] for d in out["disagreements"]} == {"drivers/net/tun.c", "fs/open.c"}
    assert validate_exports(tier(), exports, [])["status"] == "skipped"
