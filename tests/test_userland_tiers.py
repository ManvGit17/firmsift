"""Userland tiers on crafted linkage, fix data and call graphs (ADR 0008)."""

from __future__ import annotations

from typing import Any

from test_callgraph import analysis, fn

from firmsift.reachability.fixes import Change, FixData
from firmsift.reachability.userland import (
    Linkage,
    UserlandContext,
    busybox_applets,
    installed_names,
    judge,
)
from firmsift.schemas import AnalysisStatus, Component

LIBFOO_SHA = "aa" * 32


def component(name: str, files: list[str], packages: tuple[str, ...] = ()) -> Component:
    return Component.model_validate(
        {
            "bom_ref": f"{name}@1",
            "name": name,
            "version": "1",
            "version_kind": "release",
            "type": "application",
            "cpe": None,
            "cpe_source": "none",
            "purl": None,
            "confidence": 1,
            "methods": [],
            "packages": list(packages),
            "files": files,
            "properties": {},
        }
    )


def elf(path: str, **over: Any) -> Linkage:
    base: dict[str, Any] = {
        "path": path,
        "sha256": None,
        "soname": None,
        "needed": frozenset(),
        "imports": frozenset(),
        "exports": frozenset(),
        "executable": False,
    }
    return Linkage(**(base | over))


def change(path: str, *functions: str) -> Change:
    return Change(path, tuple(functions), (), False, False)


def diff_fix(*functions: str, path: str = "src/foo.c") -> FixData:
    return FixData("fix_diff", (change(path, *functions),), tuple(functions))


LIBFOO = elf(
    "usr/lib/libfoo.so.1",
    sha256=LIBFOO_SHA,
    soname="libfoo.so.1",
    exports=frozenset({"foo_used", "foo_inner", "foo_dead", "foo_cb"}),
)
APP = elf(
    "usr/bin/app",
    needed=frozenset({"libfoo.so.1", "libc.so"}),
    imports=frozenset({"foo_used", "printf"}),
    executable=True,
)
LIBBAR = elf("usr/lib/libbar.so", soname="libbar.so", exports=frozenset({"bar_fn"}))
BUSYBOX = elf("bin/busybox", executable=True, needed=frozenset({"libc.so"}))

# libfoo: foo_used -> foo_inner; foo_dead is called by nothing; foo_cb is address-taken.
FOO_GRAPH = analysis(
    [
        fn("0x10", name="foo_used"),
        fn("0x20", name="foo_inner"),
        fn("0x30", name="foo_dead"),
        fn("0x40", name="foo_cb", address_taken=True),
        fn("0x50", name="_init", roots=["init"]),
    ],
    [("0x10", "0x20")],
    sha256=LIBFOO_SHA,
)


def ctx(*extra: Linkage, **over: Any) -> UserlandContext:
    elves = {e.path: e for e in (LIBFOO, APP, LIBBAR, BUSYBOX, *extra)}
    base: dict[str, Any] = {
        "elves": elves,
        "analyses": {LIBFOO_SHA: FOO_GRAPH},
        "applets": ["ash", "sh", "ls", "udhcpc"],
        "installed": frozenset({"busybox", "libfoo", "ubus"}),
    }
    return UserlandContext(**(base | over))


FOO = component("libfoo", ["usr/lib/libfoo.so.1"])
BAR = component("libbar", ["usr/lib/libbar.so"])
BB = component("busybox", ["bin/busybox"])


def test_imported_function_is_reachable() -> None:
    v = judge(FOO, diff_fix("foo_used"), ctx())
    assert (v["verdict"], v["tier"], v["confidence"]) == ("reachable", 4, "high")
    assert "usr/bin/app" in v["evidence"]["reason"]


def test_reached_inside_the_library() -> None:
    v = judge(FOO, diff_fix("foo_inner"), ctx())
    assert (v["verdict"], v["confidence"]) == ("reachable", "medium")


def test_not_reached_is_unreachable() -> None:
    v = judge(FOO, diff_fix("foo_dead"), ctx())
    assert (v["verdict"], v["tier"], v["confidence"]) == ("unreachable", 3, "medium")
    assert v["evidence"]["functions"]["foo_dead"]["imported_exports"] == 1


def test_address_taken_function_is_reachable_through_an_indirect_site() -> None:
    assert judge(FOO, diff_fix("foo_cb"), ctx())["verdict"] == "unreachable"  # no site
    graph = analysis(
        [
            f.model_copy(update={"indirect_sites": ["0x14"]}) if f.name == "foo_used" else f
            for f in FOO_GRAPH.functions
        ],
        [("0x10", "0x20")],
        sha256=LIBFOO_SHA,
    )
    v = judge(FOO, diff_fix("foo_cb"), ctx(analyses={LIBFOO_SHA: graph}))
    assert v["verdict"] == "reachable" and "indirect" in v["evidence"]["reason"]


def test_dlsym_or_a_missing_graph_keeps_it_undecided() -> None:
    loader = elf("usr/bin/loader", executable=True, imports=frozenset({"dlopen", "dlsym"}))
    v = judge(FOO, diff_fix("foo_dead"), ctx(loader))
    assert v["verdict"] == "undecided" and "dlsym" in v["evidence"]["reason"]
    failed = analysis([], [], sha256=LIBFOO_SHA, status=AnalysisStatus.FAILED)
    for analyses in ({}, {LIBFOO_SHA: failed}):
        v = judge(FOO, diff_fix("foo_dead"), ctx(analyses=analyses))
        assert v["verdict"] == "undecided" and "no call graph" in v["evidence"]["reason"]


def test_internal_function_is_undecided() -> None:
    v = judge(FOO, diff_fix("foo_dead", "static_helper"), ctx())
    assert v["verdict"] == "undecided" and "internal" in v["evidence"]["reason"]


def test_unlinked_library_is_unused() -> None:
    v = judge(BAR, diff_fix("bar_fn"), ctx())
    assert (v["verdict"], v["tier"], v["confidence"]) == ("unused", 1, "high")
    # Any dlopen caller may load it by name: then the functions decide (no graph here).
    loader = elf("usr/bin/loader", executable=True, imports=frozenset({"dlopen"}))
    assert judge(BAR, diff_fix("bar_fn"), ctx(loader))["verdict"] == "undecided"
    user = elf("usr/bin/user", executable=True, needed=frozenset({"libbar.so"}))
    assert judge(BAR, diff_fix("bar_fn"), ctx(user))["verdict"] != "unused"


def test_busybox_applets() -> None:
    gone = judge(BB, diff_fix("next_token", path="editors/awk.c"), ctx())
    assert (gone["verdict"], gone["tier"], gone["confidence"]) == ("absent", 2, "high")
    here = judge(BB, diff_fix("x", path="networking/udhcp/dhcpc.c"), ctx())
    assert (here["verdict"], here["tier"]) == ("present", 4)
    # A changed file FirmSift can't map may belong to a shipped applet.
    fix = FixData(
        "fix_diff", (change("editors/awk.c", "a"), change("libbb/xfuncs.c", "b")), ("a", "b")
    )
    assert busybox_applets(fix) == (["awk"], False)
    assert judge(BB, fix, ctx())["verdict"] == "undecided"
    # Applets named in the description count too; with no applet table nothing is decided.
    described = FixData("description", applets=("httpd",))
    assert judge(BB, described, ctx())["verdict"] == "absent"
    assert judge(BB, described, ctx(applets=None))["verdict"] == "undecided"
    # Hand-check finds (docs/reachability.md): unlzma's decompressor is also tar's, and
    # "sh" may be hush, so neither missing name proves missing code.
    for applet in ("unlzma", "hush"):
        v = judge(BB, FixData("description", applets=(applet,)), ctx())
        assert v["verdict"] == "undecided", applet
    hush_only = ctx(applets=["ls", "ash"])
    assert judge(BB, FixData("description", applets=("hush",)), hush_only)["verdict"] == "absent"


def test_parts_that_do_not_ship() -> None:
    uboot = component("u-boot", ["usr/sbin/fw_printenv"])
    boot = FixData("fix_diff", (change("common/cmd_net.c", "do_net"),), ("do_net",))
    v = judge(uboot, boot, ctx())
    assert (v["verdict"], v["tier"]) == ("not_built", 1)
    assert "u-boot.bin" in v["evidence"]["reason"]
    tools = FixData("fix_diff", (change("tools/env/fw_env.c", "fw_setenv"),), ("fw_setenv",))
    assert judge(uboot, tools, ctx())["verdict"] == "undecided"
    header = FixData("fix_diff", (change("include/net.h"),), ())
    assert judge(uboot, header, ctx())["verdict"] == "undecided"
    ppp = component("ppp", ["usr/sbin/pppd"])
    plugin = FixData("fix_diff", (change("pppd/plugins/radius/radius.c", "f"),), ("f",))
    assert judge(ppp, plugin, ctx())["verdict"] == "not_built"
    core = FixData("fix_diff", (change("pppd/eap.c", "eap_input"),), ("eap_input",))
    assert judge(ppp, core, ctx())["verdict"] == "undecided"


def test_openwrt_projects() -> None:
    owrt = component("openwrt", [])
    v = judge(owrt, FixData("fix_diff", projects=("ubus",)), ctx())
    assert (v["verdict"], v["tier"]) == ("present", 4)
    v = judge(owrt, FixData("fix_diff", projects=("uhttpd",)), ctx())
    assert (v["verdict"], v["tier"]) == ("not_built", 1)
    assert judge(owrt, FixData("none"), ctx())["verdict"] == "undecided"


def test_no_fix_data_is_undecided() -> None:
    v = judge(FOO, FixData("none"), ctx())
    assert (v["verdict"], v["fix_source"]) == ("undecided", "none")
    assert "no fix data" in v["evidence"]["reason"]


def test_installed_names() -> None:
    comps = [component("hostapd", [], packages=("wpad-mini 2018-12-02-c2c6c01b-11",))]
    assert installed_names(comps) == {"hostapd", "wpad-mini"}
