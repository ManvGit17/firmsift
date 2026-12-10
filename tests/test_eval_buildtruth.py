"""evaluation build truth (ADR 0009): readelf compile units → built-in and module file lists."""

import pytest

from firmsift.evaluation import buildtruth
from firmsift.reachability.refdata import RefDataError

B = "/builder/shared-workdir/build/build_dir/target-mips_24kc_musl/linux-ath79_generic"
MESH = f"{B}/backports-5.10.168-1/net/mac80211/mesh.c"

# binutils `readelf --debug-dump=info --dwarf-depth=1`, trimmed: DWARF 4 indirect strings,
# a DWARF 5 strx form, a non-CU DIE at depth 0, and the banner line the script adds.
READELF = f"""File: ./debug/vmlinux
Contents of the .debug_info section:

  Compilation Unit @ offset 0x0:
   Length:        0x2c3 (32-bit)
   Version:       4
 <0><b>: Abbrev Number: 1 (DW_TAG_compile_unit)
    <c>   DW_AT_producer    : (indirect string, offset: 0x5b): GNU C89 8.4.0 -mabi=32
    <10>   DW_AT_language    : 1	(ANSI C)
    <11>   DW_AT_name        : (indirect string, offset: 0x1a2): init/main.c
    <15>   DW_AT_comp_dir    : (indirect string, offset: 0x0): {B}/linux-5.10.176
 <1><1d>: Abbrev Number: 2 (DW_TAG_base_type)
    <1e>   DW_AT_name        : int
 <0><2c7>: Abbrev Number: 1 (DW_TAG_compile_unit)
    <2c8>   DW_AT_name        : (strx1) (offset: 0x1c): net/ipv4/tcp_output.c
    <2c9>   DW_AT_comp_dir    : (strx1) (offset: 0x0): {B}/linux-5.10.176
 <0><300>: Abbrev Number: 7 (DW_TAG_compile_unit)
    <301>   DW_AT_name        : /builder/staging_dir/toolchain/lib/gcc/crtstuff.c
    <302>   DW_AT_comp_dir    : /build
BANNER ./debug/vmlinux: Linux version 5.10.176 (builder@buildhost) (mips-openwrt-linux-musl-gcc)
File: ./debug/modules/mac80211.ko
 <0><b>: Abbrev Number: 1 (DW_TAG_compile_unit)
    <11>   DW_AT_name        : (indirect string, offset: 0x10): {MESH}
    <15>   DW_AT_comp_dir    : (indirect string, offset: 0x0): {B}/linux-5.10.176
 <0><40>: Abbrev Number: 1 (DW_TAG_compile_unit)
    <41>   DW_AT_name        : ../backports-5.10.168-1/net/mac80211/rx.c
    <42>   DW_AT_comp_dir    : {B}/linux-5.10.176
 <0><50>: Abbrev Number: 1 (DW_TAG_compile_unit)
    <51>   DW_AT_name        : scripts/module-common.c
    <52>   DW_AT_comp_dir    : {B}/linux-5.10.176
File: ./debug/modules/nf_conntrack.ko
 <0><b>: Abbrev Number: 1 (DW_TAG_compile_unit)
    <11>   DW_AT_name        : net/netfilter/nf_conntrack_core.c
    <15>   DW_AT_comp_dir    : {B}/linux-5.10.176
"""


def test_parse_readelf_takes_compile_units_and_banner() -> None:
    units, banners = buildtruth.parse_readelf(READELF)
    assert units["./debug/vmlinux"] == [
        ("init/main.c", f"{B}/linux-5.10.176"),
        ("net/ipv4/tcp_output.c", f"{B}/linux-5.10.176"),
        ("/builder/staging_dir/toolchain/lib/gcc/crtstuff.c", "/build"),
    ]
    assert len(units["./debug/modules/mac80211.ko"]) == 3
    assert banners["./debug/vmlinux"].startswith("Linux version 5.10.176 ")


def test_tree_path_takes_the_innermost_versioned_root() -> None:
    k = f"{B}/linux-5.10.176"
    assert buildtruth.tree_path("init/main.c", k) == ("linux", "init/main.c")
    # backports is built inside the kernel's build directory: the inner root wins
    nested = f"{k}/backports-5.10.168-1/net/mac80211/mesh.c"
    assert buildtruth.tree_path(nested, k) == ("backports", "net/mac80211/mesh.c")
    assert buildtruth.tree_path("../backports-5.10.168-1/net/mac80211/rx.c", k) == (
        "backports",
        "net/mac80211/rx.c",
    )
    assert buildtruth.tree_path("crtstuff.c", "/build") is None


def test_build_dwarf_index() -> None:
    units, banners = buildtruth.parse_readelf(READELF)
    idx = buildtruth.build_dwarf_index(units, banners)
    assert idx["builtin"] == ["init/main.c", "net/ipv4/tcp_output.c"]
    assert idx["modules"]["mac80211"]["tree"] == "backports"
    assert idx["modules"]["mac80211"]["files"] == ["net/mac80211/mesh.c", "net/mac80211/rx.c"]
    assert idx["modules"]["nf_conntrack"]["tree"] == "linux"
    assert idx["unplaced_units"] == 1
    with pytest.raises(RefDataError):
        buildtruth.build_dwarf_index({"./debug/modules/x.ko": []}, {})
