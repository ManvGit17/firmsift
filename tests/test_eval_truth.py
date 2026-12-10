"""evaluation truth labels (ADR 0009): build truth per file, version-diff truth, per-CVE labels."""

from typing import Any

from firmsift.evaluation import truth
from firmsift.evaluation.truth import ImageTruthInputs, Later

DWARF: dict[str, Any] = {
    "kind": "dwarf",
    "builtin": ["net/ipv4/tcp_output.c", "kernel/fork.c"],
    "modules": {
        "jfs": {"tree": "linux", "files": ["fs/jfs/jfs_imap.c"]},
        "nf_conntrack": {"tree": "linux", "files": ["net/netfilter/nf_conntrack_core.c"]},
        "mac80211": {"tree": "backports", "files": ["net/mac80211/mesh.c"]},
    },
}
SHIPPED = frozenset({"nf_conntrack", "mac80211"})


def test_dwarf_file_states() -> None:
    f = truth.dwarf_file
    assert f("net/ipv4/tcp_output.c", "linux", DWARF, SHIPPED).state == "shipped"
    assert f("net/netfilter/nf_conntrack_core.c", "linux", DWARF, SHIPPED).state == "shipped"
    jfs = f("fs/jfs/jfs_imap.c", "linux", DWARF, SHIPPED)
    assert (jfs.state, "jfs.ko" in jfs.why) == ("not_shipped", True)
    assert f("fs/nilfs2/segment.c", "linux", DWARF, SHIPPED).state == "not_shipped"
    # headers never compile on their own; assembler may lack debug info: never "not shipped"
    assert f("include/linux/skbuff.h", "linux", DWARF, SHIPPED).state == "unknown"
    assert f("arch/mips/kernel/entry.S", "linux", DWARF, SHIPPED).state == "unknown"
    # backports: only backports modules count, and the kernel's own build doesn't
    assert f("net/mac80211/mesh.c", "linux-backports", DWARF, SHIPPED).state == "shipped"
    assert f("net/mac80211/mesh.c", "linux", DWARF, SHIPPED).state == "not_shipped"
    outside = f("net/ipv4/tcp.c", "linux-backports", DWARF, SHIPPED, frozenset({"x.c"}))
    assert outside.state == "not_shipped"


def test_combine_is_all_or_nothing() -> None:
    s, n, u = (truth.FileTruth("a.c", st, "") for st in ("shipped", "not_shipped", "unknown"))
    assert truth.combine([n, s])[0] == "shipped"
    assert truth.combine([n, n])[0] == "not_shipped"
    assert truth.combine([n, u])[0] == "unknown"
    assert truth.combine([])[0] == "unknown"


CNA = {
    "files": ["fs/jfs/jfs_imap.c"],
    "default_status": "affected",
    "versions": [
        {"version": "2.6.12", "status": "affected"},
        {"version": "0", "lessThan": "2.6.12", "status": "unaffected", "versionType": "semver"},
        {
            "version": "5.4.250",
            "lessThanOrEqual": "5.4.*",
            "status": "unaffected",
            "versionType": "semver",
        },
        {
            "version": "6.6",
            "lessThanOrEqual": "*",
            "status": "unaffected",
            "versionType": "original_commit_for_fix",
        },
    ],
}


def later(release: str, linux: str, matched: frozenset[str] = frozenset()) -> Later:
    return Later(release, {"linux": linux}, {"linux": matched})


def test_kernel_fixed_later_uses_the_cna() -> None:
    aff, fixed, _ = truth.kernel_fixed_later(
        "linux", "CVE-1", CNA, "4.14.275", [later("21.02.7", "5.4.238")]
    )
    assert (aff, fixed) == ("yes", "no")  # 5.4.238 < 5.4.250: still affected
    aff, fixed, why = truth.kernel_fixed_later(
        "linux",
        "CVE-1",
        CNA,
        "4.14.275",
        [later("21.02.7", "5.4.238"), later("24.10.8", "6.6.144")],
    )
    assert (aff, fixed) == ("yes", "yes") and "24.10.8" in why
    # no CNA record: the later image's own NVD match list decides
    _, fixed, why = truth.kernel_fixed_later(
        "linux", "CVE-2", None, "4.14.275", [later("24.10.8", "6.6.144")]
    )
    assert fixed == "yes" and "NVD" in why
    _, fixed, _ = truth.kernel_fixed_later(
        "linux", "CVE-2", None, "4.14.275", [later("24.10.8", "6.6.144", frozenset({"CVE-2"}))]
    )
    assert fixed == "no"
    assert truth.kernel_fixed_later("linux", "CVE-2", None, "4.14.275", [])[1] == "unknown"


def test_userland_fixed_later() -> None:
    lt = [Later("24.10.8", {"dnsmasq": "2.90"}, {"dnsmasq": frozenset({"CVE-B"})})]
    assert truth.userland_fixed_later("dnsmasq", "CVE-A", lt)[0] == "yes"
    assert truth.userland_fixed_later("dnsmasq", "CVE-B", lt)[0] == "no"
    assert truth.userland_fixed_later("busybox", "CVE-A", lt)[0] == "unknown"


def inputs(**kw: Any) -> ImageTruthInputs:
    base: dict[str, Any] = {
        "kind": "dwarf",
        "build": DWARF,
        "image_modules": SHIPPED,
        "vulns": {},
        "versions": {"linux": "4.14.275", "linux-backports": "4.19.237", "dnsmasq": "2.80"},
        "later": [Later("24.10.8", {"linux": "6.6.144", "dnsmasq": "2.90"}, {})],
    }
    return ImageTruthInputs(**(base | kw))


def test_label_cve_positive_negative_and_unknown() -> None:
    vulns = {
        "CVE-POS": {**CNA, "files": ["net/ipv4/tcp_output.c"]},
        "CVE-NEG": CNA,  # jfs.ko is not in the image
        "CVE-HDR": {**CNA, "files": ["include/linux/skbuff.h"]},
        "CVE-OLD": {
            **CNA,
            "files": ["net/ipv4/tcp_output.c"],
            "versions": [
                {
                    "version": "0",
                    "lessThan": "4.15",
                    "status": "unaffected",
                    "versionType": "semver",
                }
            ],
        },
    }
    pairs = [("linux", c) for c in vulns] + [("linux-backports", "CVE-NEG"), ("dnsmasq", "CVE-D")]
    labels = truth.label_image(pairs, inputs(vulns=vulns))
    assert labels["CVE-POS"].label == "positive"
    assert labels["CVE-NEG"].label == "negative"  # both pairs: not shipped
    assert labels["CVE-HDR"].label == "unknown"
    # compiled in, but the CNA says this version never had the bug: a version false positive
    assert labels["CVE-OLD"].label == "negative"
    assert labels["CVE-D"].label == "positive"  # component truth, fixed by 24.10.8's dnsmasq


def test_hand_rows_and_u_boot() -> None:
    hand = {("ppp", "CVE-P"): ("not_shipped", "only pppdump changed; not installed")}
    pairs = [("ppp", "CVE-P"), ("u-boot", "CVE-U"), ("openwrt", "CVE-O")]
    labels = truth.label_image(pairs, inputs(hand=hand))
    assert labels["CVE-P"].label == "negative" and labels["CVE-P"].source == "hand"
    assert labels["CVE-U"].label == "unknown"
    assert labels["CVE-O"].label == "unknown"  # umbrella component: no row, no label


def test_no_build_truth_is_unknown_not_negative() -> None:
    labels = truth.label_image(
        [("linux", "CVE-NEG")], inputs(kind="none", build=None, vulns={"CVE-NEG": CNA})
    )
    assert labels["CVE-NEG"].label == "unknown"


def test_config_truth_treats_unlisted_symbols_as_not_set() -> None:
    tree = {
        "files": ["fs/jfs/jfs_imap.c", "fs/Makefile", "fs/jfs/Makefile", "Makefile"],
        "kbuild": {
            "Makefile": "obj-y += fs/\n",
            "fs/Makefile": "obj-$(CONFIG_JFS_FS) += jfs/\n",
            "fs/jfs/Makefile": "obj-$(CONFIG_JFS_FS) += jfs.o\njfs-y := jfs_imap.o\n",
        },
    }
    kb = truth.config_kbuild(tree, {"CONFIG_EXT4_FS": "y"}, "mips", [])
    f = truth.config_file("fs/jfs/jfs_imap.c", "linux", kb, SHIPPED, None)
    assert f.state == "not_shipped"
    kb = truth.config_kbuild(tree, {"CONFIG_JFS_FS": "m"}, "mips", [])
    f = truth.config_file("fs/jfs/jfs_imap.c", "linux", kb, frozenset({"jfs"}), None)
    assert f.state == "shipped"


MAKEFILES = {
    "kernel/sched/Makefile": "obj-y += core.o\nobj-y += build_utility.o\n",
    "lib/xz/Makefile": (
        "obj-$(CONFIG_XZ_DEC) += xz_dec.o\n"
        "xz_dec-y := xz_dec_syms.o xz_dec_stream.o \\n\txz_dec_lzma2.o\n"
    ),
    "fs/jfs/Makefile": "obj-$(CONFIG_JFS_FS) += jfs.o\njfs-y := super.o jfs_imap.o\n",
    "net/bridge/Makefile": (
        "obj-$(CONFIG_BRIDGE) += bridge.o\nbridge-y := br.o\n"
        "bridge-$(CONFIG_BRIDGE_CFM) += br_cfm.o br_cfm_netlink.o\n"
    ),
}
UNITY: dict[str, Any] = {
    "kind": "dwarf",
    "builtin": ["kernel/sched/build_utility.c", "lib/xz/xz_dec_stream.c", "net/bridge/br.c"],
    "modules": {"jfs": {"tree": "linux", "files": ["fs/jfs/super.c"]}},
}


def test_dwarf_truth_reads_kbuild_for_files_without_a_unit() -> None:
    f = truth.dwarf_file
    # unity build: clock.c is #included by build_utility.c, never a unit of its own
    clock = f("kernel/sched/clock.c", "linux", UNITY, SHIPPED, None, MAKEFILES)
    assert clock.state == "unknown" and "#included" in clock.why
    # composite object: a sibling was compiled into vmlinux, so the whole object was
    syms = f("lib/xz/xz_dec_syms.c", "linux", UNITY, SHIPPED, None, MAKEFILES)
    assert syms.state == "shipped" and "xz_dec_stream.c" in syms.why
    # composite in a module that isn't in the image: not shipped, with that reason
    imap = f("fs/jfs/jfs_imap.c", "linux", UNITY, SHIPPED, None, MAKEFILES)
    assert imap.state == "not_shipped" and "jfs.ko" in imap.why
    # a CONFIG-conditional part with no unit was not compiled, whatever its siblings did
    cfm = f("net/bridge/br_cfm.c", "linux", UNITY, SHIPPED, None, MAKEFILES)
    assert cfm.state == "not_shipped"
    # without Makefiles the old answer stands
    assert f("kernel/sched/clock.c", "linux", UNITY, SHIPPED).state == "not_shipped"


def test_kbuild_role() -> None:
    assert truth.kbuild_role("kernel/sched/core.c", MAKEFILES) == ("object", [])
    assert truth.kbuild_role("kernel/sched/clock.c", MAKEFILES) == ("none", [])
    role, sibs = truth.kbuild_role("lib/xz/xz_dec_syms.c", MAKEFILES)
    assert role == "part" and sibs == ["lib/xz/xz_dec_lzma2.c", "lib/xz/xz_dec_stream.c"]
    assert truth.kbuild_role("net/x/y.c", MAKEFILES) == ("unknown", [])
    assert truth.kbuild_role("net/bridge/br_cfm.c", MAKEFILES) == ("conditional", [])
