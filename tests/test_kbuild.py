"""The Kbuild evaluator on a crafted tree (ADR 0008)."""

from __future__ import annotations

from typing import Any

from firmsift.reachability.kbuild import Config, Kbuild, parse_config, t_and, t_or

TREE = {
    "Makefile": "core-y += kernel/ fs/\ndrivers-y := drivers/\n",
    "fs/Makefile": (
        "obj-$(CONFIG_EXT4_FS) += ext4/\n"
        "obj-$(CONFIG_CIFS) += cifs/\n"
        "obj-y += open.o\n"
        "obj-$(CONFIG_UNMENTIONED) += mystery.o\n"
    ),
    "fs/ext4/Makefile": (
        "obj-$(CONFIG_EXT4_FS) += ext4.o\n"
        "ext4-y := balloc.o \\\n\tinode.o\n"
        "ext4-$(CONFIG_EXT4_FS_POSIX_ACL) += acl.o\n"
        "ccflags-y += -I$(src)\n"
    ),
    "fs/cifs/Makefile": "obj-$(CONFIG_CIFS) += cifs.o\ncifs-y := smb2ops.o\n",
    "drivers/Makefile": (
        "obj-$(CONFIG_NET) += net/\n"
        "ifeq ($(CONFIG_PCI),y)\nobj-y += pci/\nelse\nobj-y += nopci/\nendif\n"
        "ifdef CONFIG_USB\nobj-y += usb/\nendif\n"
        "ifeq ($(CONFIG_UNMENTIONED),y)\nobj-y += weird/\nendif\n"
    ),
    "drivers/net/Makefile": (
        "NETDRV := tun.o\n"
        "obj-$(CONFIG_TUN) += $(NETDRV)\n"
        "obj-$(CONFIG_PPP) += ppp_generic.o\n"
        "include $(srctree)/drivers/net/Makefile.extra\n"
    ),
    "drivers/net/Makefile.extra": "obj-$(CONFIG_VETH) += veth.o\n",
    "drivers/pci/Makefile": "obj-y += pci.o\n",
    "drivers/nopci/Makefile": "obj-y += stub.o\n",
    "drivers/usb/Makefile": "obj-$(CONFIG_USB) += core.o\n",
    "drivers/weird/Makefile": "obj-y += w.o\n",
    "drivers/opaque/Makefile": (
        "obj-$(CONFIG_OPAQUE_OFF) += o.o\n$(foreach x,$(L),$(eval obj-y += $(x).o))\n"
    ),
    "arch/mips/Makefile": "core-y += arch/mips/kernel/\n",
    "arch/mips/Kbuild.platforms": "",
    "arch/mips/ath79/Platform": (
        "platform-$(CONFIG_ATH79) += ath79/\nload-$(CONFIG_ATH79) += 0x80060000\n"
    ),
    "arch/mips/ralink/Platform": "platform-$(CONFIG_RALINK) += ralink/\n",
    "arch/mips/kernel/Makefile": "obj-y += setup.o\n",
    "arch/mips/ath79/Makefile": "obj-y += setup.o\n",
    "arch/mips/ralink/Makefile": "obj-y += rt.o\n",
}
FILES = {
    p.replace("Makefile", "x").rsplit("/", 1)[0] + "/" + f
    for p, f in [
        ("fs/ext4/Makefile", "balloc.c"),
        ("fs/ext4/Makefile", "inode.c"),
        ("fs/ext4/Makefile", "acl.c"),
        ("fs/ext4/Makefile", "orphan.c"),
        ("fs/cifs/Makefile", "smb2ops.c"),
        ("fs/Makefile", "open.c"),
        ("fs/Makefile", "mystery.c"),
        ("drivers/net/Makefile", "tun.c"),
        ("drivers/net/Makefile", "ppp_generic.c"),
        ("drivers/net/Makefile", "veth.c"),
        ("drivers/pci/Makefile", "pci.c"),
        ("drivers/nopci/Makefile", "stub.c"),
        ("drivers/usb/Makefile", "core.c"),
        ("drivers/weird/Makefile", "w.c"),
        ("drivers/opaque/Makefile", "o.c"),
        ("arch/mips/kernel/Makefile", "setup.c"),
        ("arch/mips/ath79/Makefile", "setup.c"),
        ("arch/mips/ralink/Makefile", "rt.c"),
    ]
} | {"arch/x86/kernel/setup.c", "tools/perf/x.c", "fs/ext4/ext4.h"}

CONFIG = parse_config(
    [
        "CONFIG_EXT4_FS=y\n# CONFIG_EXT4_FS_POSIX_ACL is not set\n# CONFIG_CIFS is not set\n"
        "CONFIG_NET=y\nCONFIG_PCI=y\nCONFIG_TUN=m\n# CONFIG_PPP is not set\nCONFIG_VETH=m\n"
        "# CONFIG_OPAQUE_OFF is not set\nCONFIG_ATH79=y\n# CONFIG_RALINK is not set\n",
        "# CONFIG_USB is not set\n",  # a later file wins
    ]
)


def kb(**overrides: frozenset[str]) -> Kbuild:
    return Kbuild(TREE, FILES, Config(CONFIG, overrides), arch="mips")


def test_tristate_logic() -> None:
    assert (
        t_and("y", "m") == "m"
        and t_and("m", "unknown") == "unknown"
        and t_and("unknown", "n") == "n"
    )
    assert t_or(["m", "unknown"]) == "unknown" and t_or(["n", "m"]) == "m" and t_or([]) == "n"


def test_config_merge_later_files_win() -> None:
    assert CONFIG["CONFIG_USB"] == "n" and CONFIG["CONFIG_EXT4_FS"] == "y"


def test_composites_and_conditional_members() -> None:
    k = kb()
    assert k.file_state("fs/ext4/inode.c").state == "y"  # continuation line
    acl = k.file_state("fs/ext4/acl.c")
    assert acl.state == "n" and "CONFIG_EXT4_FS_POSIX_ACL" in acl.symbols
    assert k.file_state("fs/ext4/orphan.c").state == "unknown"  # not referenced
    assert k.file_state("fs/cifs/smb2ops.c").state == "n"  # directory not descended
    assert k.file_state("fs/open.c").state == "y"


def test_unknown_symbols_stay_unknown() -> None:
    k = kb()
    assert k.file_state("fs/mystery.c").state == "unknown"
    assert k.file_state("drivers/weird/w.c").state == "unknown"


def test_modules_variables_and_includes() -> None:
    k = kb()
    tun = k.file_state("drivers/net/tun.c")
    assert tun.state == "m" and tun.modules == ("tun",)
    assert k.file_state("drivers/net/veth.c").state == "m"  # from the included file
    assert k.file_state("drivers/net/ppp_generic.c").state == "n"


def test_kmod_overrides_are_possibilities() -> None:
    k = kb(CONFIG_PPP=frozenset({"m"}))
    ppp = k.file_state("drivers/net/ppp_generic.c")
    assert ppp.state == "m" and ppp.modules == ("ppp_generic",)
    for values in ({"m", "y"}, {"y"}, {"unknown"}):
        state = kb(CONFIG_PPP=frozenset(values)).file_state("drivers/net/ppp_generic.c").state
        assert state == "unknown", values
    # A built-in symbol stays built in; an unmentioned one with a kmod stays unknown.
    assert Config({"CONFIG_A": "y"}, {"CONFIG_A": frozenset({"m"})}).tri("CONFIG_A") == "y"
    assert Config({}, {"CONFIG_A": frozenset({"m"})}).tri("CONFIG_A") == "unknown"
    assert Config({"CONFIG_A": "n"}, {"CONFIG_A": frozenset({"n"})}).tri("CONFIG_A") == "n"


def test_ifeq_else_ifdef() -> None:
    k = kb()
    assert k.file_state("drivers/pci/pci.c").state == "y"
    assert k.file_state("drivers/nopci/stub.c").state == "n"
    assert k.file_state("drivers/usb/core.c").state == "n"


def test_opaque_makefile_never_gives_n() -> None:
    state = kb().file_state("drivers/opaque/o.c")
    assert state.state == "unknown" and "foreach" in state.reason
    k = Kbuild(TREE, FILES, Config(CONFIG), arch="mips", opaque_paths={"drivers/net/Makefile"})
    assert k.file_state("drivers/net/ppp_generic.c").state == "unknown"


def test_arch_platforms_and_paths() -> None:
    k = kb()
    assert k.file_state("arch/mips/kernel/setup.c").state == "y"
    assert k.file_state("arch/mips/ath79/setup.c").state == "y"
    assert k.file_state("arch/mips/ralink/rt.c").state == "n"
    x86 = k.file_state("arch/x86/kernel/setup.c")
    assert x86.state == "n" and "other architecture" in x86.reason
    assert k.file_state("tools/perf/x.c").state == "n"
    assert k.file_state("fs/ext4/ext4.h").state == "unknown"
    assert k.file_state("fs/ext4/gone.c").state == "unknown"


def test_kconfig_select_and_prompts_limit_what_n_means() -> None:
    values = parse_config(
        [
            "# CONFIG_ACL is not set\n# CONFIG_HIDDEN is not set\n# CONFIG_QUIET is not set\n"
            "CONFIG_EXT4=y\n# CONFIG_OFF is not set\nCONFIG_LIB=m\n# CONFIG_COND is not set\n"
        ]
    )
    kconfig: dict[str, dict[str, Any]] = {
        "ACL": {"prompt": True, "selected_by": [["EXT4", ""]]},
        "HIDDEN": {"prompt": False, "default": True, "selected_by": []},
        "QUIET": {"prompt": True, "selected_by": [["OFF", ""]]},
        "EXT4": {"prompt": True, "selected_by": []},
        "OFF": {"prompt": True, "selected_by": []},
        "LIB": {"prompt": True, "selected_by": [["EXT4", "EXT4_FS"]]},
        "COND": {"prompt": True, "prompt_if": True, "default": True, "selected_by": []},
    }
    cfg = Config(values, kconfig=kconfig)
    assert cfg.tri("CONFIG_ACL") == "unknown"  # selected by a built-in symbol
    assert cfg.tri("CONFIG_HIDDEN") == "unknown"  # no prompt: "is not set" is ignored
    assert cfg.tri("CONFIG_QUIET") == "n"  # only selected by symbols that are off
    assert cfg.tri("CONFIG_LIB") == "unknown"  # m, but a built-in symbol may select it
    assert cfg.tri("CONFIG_COND") == "unknown"  # the prompt may be hidden
    assert cfg.tri("CONFIG_NOT_IN_KCONFIG") == "unknown"
    assert cfg.tri("CONFIG_EXT4") == "y"
