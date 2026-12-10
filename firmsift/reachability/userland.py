"""Userland tiers (ADR 0008): is the vulnerable code shipped, and is it reachable?

Only names FirmSift can see are used: the dynamic symbols every ELF file keeps (imports,
exports, DT_NEEDED, SONAME), BusyBox's applet table, the installed packages and
binary analysis's call graphs. Internal functions of sstripped files have no names, so a CVE whose
fix touched only those is ``undecided``, never guessed.

Checks, in order (the first that decides wins):

1. ``not_built`` (tier 1): the fix is in a part of the component this image doesn't ship:
   an OpenWrt package that isn't installed; U-Boot's bootloader when only its environment
   tools ship; a ppp tool that isn't installed.
2. ``unused`` (tier 1): the component is libraries only, nothing in the image links them
   (DT_NEEDED), and nothing imports ``dlopen``.
3. ``absent`` (tier 2): every BusyBox applet the CVE is in is missing from the binary, each
   is one whose code is in its own source file, and no applet name that could stand in for
   it (``sh`` for ``hush``) is present.
4. Library functions, located by export name: imported by another file → ``reachable``;
   otherwise judged on the library's call graph from the exports other files import, its
   init code and everything an indirect call may reach (binary analysis's over-approximation):
   not reached → ``unreachable`` (tier 3, medium), reached → ``reachable``.
"""

from __future__ import annotations

import posixpath
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from firmsift.binary.callgraph import reachable
from firmsift.reachability.fixes import Change, FixData
from firmsift.schemas import AnalysisStatus, BinaryAnalysis, Component

DLOPEN = frozenset({"dlopen", "dlmopen"})
DLSYM = frozenset({"dlsym", "dlvsym"})

# BusyBox source files → the applets compiled from them. Files not listed decide nothing.
BUSYBOX_APPLETS: dict[str, tuple[str, ...]] = {
    "editors/awk.c": ("awk",),
    "editors/sed.c": ("sed",),
    "editors/vi.c": ("vi",),
    "editors/diff.c": ("diff",),
    "editors/patch.c": ("patch",),
    "editors/ed.c": ("ed",),
    "shell/ash.c": ("ash", "sh"),
    "shell/hush.c": ("hush",),
    "networking/wget.c": ("wget",),
    "networking/nslookup.c": ("nslookup",),
    "networking/httpd.c": ("httpd",),
    "networking/telnetd.c": ("telnetd",),
    "networking/telnet.c": ("telnet",),
    "networking/tftp.c": ("tftp", "tftpd"),
    "networking/ntpd.c": ("ntpd",),
    "networking/ftpd.c": ("ftpd",),
    "networking/ftpgetput.c": ("ftpget", "ftpput"),
    "networking/nc.c": ("nc",),
    "networking/nc_bloaty.c": ("nc",),
    "networking/traceroute.c": ("traceroute", "traceroute6"),
    "networking/arping.c": ("arping",),
    "networking/zcip.c": ("zcip",),
    "archival/tar.c": ("tar",),
    "archival/cpio.c": ("cpio",),
    "archival/unzip.c": ("unzip",),
    "archival/rpm.c": ("rpm", "rpm2cpio"),
    "archival/dpkg.c": ("dpkg",),
    "archival/dpkg_deb.c": ("dpkg-deb",),
    "archival/ar.c": ("ar",),
    "miscutils/less.c": ("less",),
    "miscutils/man.c": ("man",),
    "miscutils/crontab.c": ("crontab",),
    "miscutils/crond.c": ("crond",),
    "loginutils/login.c": ("login",),
    "loginutils/passwd.c": ("passwd",),
    "loginutils/su.c": ("su",),
    "util-linux/mount.c": ("mount",),
    "util-linux/hexdump.c": ("hexdump",),
    "util-linux/hexdump_xxd.c": ("xxd",),
}
BUSYBOX_DIR_APPLETS: dict[str, tuple[str, ...]] = {
    "networking/udhcp/": ("udhcpc", "udhcpd", "udhcpc6", "dumpleases", "udhcprelay"),
}

# Applets whose code is only in the files above: a missing name means missing code. Others
# (unlzma's decompressor, used by tar; libbb) may be compiled in for another applet.
SELF_CONTAINED = frozenset(
    a for apps in (*BUSYBOX_APPLETS.values(), *BUSYBOX_DIR_APPLETS.values()) for a in apps
)
# Names another applet's code can stand behind (FEATURE_SH_IS_HUSH, FEATURE_BASH_IS_ASH...).
MAY_STAND_IN = {"hush": ("sh", "bash"), "ash": ("sh", "bash")}

# Parts of a component, by source path, and the file each part ships as.
PARTS: dict[str, tuple[tuple[str, str], ...]] = {
    # U-Boot in a sysupgrade image is only its environment tools (tools/env/Makefile).
    "u-boot": (
        ("tools/env/", "fw_printenv"),
        ("lib/crc32.c", "fw_printenv"),
        ("lib/ctype.c", "fw_printenv"),
        ("lib/linux_string.c", "fw_printenv"),
        ("lib/aes.c", "fw_printenv"),  # CONFIG_ENV_AES, in tools/env until 2017
        ("env/attr.c", "fw_printenv"),
        ("env/flags.c", "fw_printenv"),
        ("common/env_attr.c", "fw_printenv"),
        ("common/env_flags.c", "fw_printenv"),
        ("", "u-boot.bin"),  # everything else is the bootloader
    ),
    "ppp": (
        ("pppd/plugins/rp-pppoe/", "rp-pppoe.so"),
        ("pppd/plugins/pppoe/", "pppoe.so"),
        ("pppd/plugins/pppol2tp/", "pppol2tp.so"),
        ("pppd/plugins/radius/", "radius.so"),
        ("pppd/plugins/pppoatm/", "pppoatm.so"),
        ("pppd/", "pppd"),
        ("chat/", "chat"),
        ("pppdump/", "pppdump"),
        ("pppstats/", "pppstats"),
    ),
}


@dataclass(frozen=True)
class Linkage:
    """What the dynamic linker sees of one ELF file."""

    path: str  # inside the root filesystem
    sha256: str | None
    soname: str | None
    needed: frozenset[str]
    imports: frozenset[str]
    exports: frozenset[str]
    executable: bool


@dataclass
class UserlandContext:
    elves: dict[str, Linkage]  # by root-filesystem path
    analyses: dict[str, BinaryAnalysis]  # binary analysis, by SHA-256
    applets: list[str] | None = None  # BusyBox's applet table, when the image has one
    installed: frozenset[str] = frozenset()  # package and component names
    limits: list[str] = field(default_factory=list)
    # Evaluation only (ADR 0009): pretend no file imports dlopen/dlsym, to count what the
    # `unused` and `unreachable` tiers would decide without that guard. Never set in the
    # pipeline; verdicts made with it are not stored.
    ignore_dynamic_loading: bool = False

    @property
    def dlopen_users(self) -> list[str]:
        if self.ignore_dynamic_loading:
            return []
        return sorted(p for p, e in self.elves.items() if e.imports & DLOPEN)

    @property
    def dlsym_users(self) -> list[str]:
        if self.ignore_dynamic_loading:
            return []
        return sorted(p for p, e in self.elves.items() if e.imports & DLSYM)


def installed_names(components: Iterable[Component]) -> frozenset[str]:
    names: set[str] = set()
    for c in components:
        names.add(c.name)
        names |= {p.split(" ", 1)[0] for p in c.packages}
    return frozenset(names)


def _verdict(
    verdict: str, tier: int | None, confidence: str | None, fix: FixData, **evidence: Any
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "verdict": verdict,
        "fix_source": fix.source,
        "evidence": {"fix": fix.as_dict(), **evidence},
    }
    if tier is not None:
        out["tier"] = tier
    if confidence is not None:
        out["confidence"] = confidence
    return out


def _code_changes(fix: FixData) -> list[Change]:
    return [c for c in fix.changes if c.path.endswith((".c", ".cc", ".cpp", ".S"))]


def _part_of(component: str, path: str) -> str | None:
    for prefix, shipped_as in PARTS.get(component, ()):
        if path == prefix or (prefix.endswith("/") and path.startswith(prefix)) or not prefix:
            return shipped_as
    return None


def _component_basenames(component: Component) -> set[str]:
    return {posixpath.basename(p) for p in component.files}


def judge_parts(component: Component, fix: FixData) -> dict[str, Any] | None:
    """Tier 1: every changed source file belongs to a part the image doesn't ship."""
    if component.name not in PARTS or fix.source != "fix_diff":
        return None
    changes = fix.changes
    if not changes or any(not c.path.endswith((".c", ".S")) for c in changes):
        return None  # a header may be shared by the parts that do ship
    ships = _component_basenames(component)
    parts = {c.path: _part_of(component.name, c.path) for c in changes}
    if any(p is None or p in ships for p in parts.values()):
        return None
    names = sorted({str(p) for p in parts.values()})
    return _verdict(
        "not_built",
        1,
        "high",
        fix,
        reason=(
            f"the fix changes only {', '.join(names)}; this image ships "
            f"{', '.join(sorted(ships & {s for _, s in PARTS[component.name]})) or 'none of them'}"
        ),
        parts=parts,
    )


def judge_openwrt(fix: FixData, ctx: UserlandContext) -> dict[str, Any] | None:
    if not fix.projects:
        return None
    shipped = [p for p in fix.projects if p in ctx.installed]
    if shipped:
        return _verdict("present", 4, "high", fix, reason=f"{', '.join(shipped)} is installed")
    return _verdict(
        "not_built",
        1,
        "high",
        fix,
        reason=f"the fix is in OpenWrt's {', '.join(fix.projects)}, not installed in this image",
    )


def busybox_applets(fix: FixData) -> tuple[list[str], bool]:
    """Applets a BusyBox CVE is in, and whether every changed file was mapped."""
    applets = set(fix.applets)
    complete = True
    for c in fix.changes:
        mapped = BUSYBOX_APPLETS.get(c.path)
        if mapped is None:
            for prefix, apps in BUSYBOX_DIR_APPLETS.items():
                if c.path.startswith(prefix):
                    mapped = apps
        if mapped is None:
            complete = False
        else:
            applets |= set(mapped)
    return sorted(applets), complete


def judge_busybox(fix: FixData, ctx: UserlandContext) -> dict[str, Any] | None:
    applets, complete = busybox_applets(fix)
    if not applets or ctx.applets is None:
        return None
    present = sorted(set(applets) & set(ctx.applets))
    if present:
        return _verdict("present", 4, "high", fix, reason=f"applet {present[0]} is in busybox")
    if not complete:
        return None  # a changed file FirmSift can't map may be in a shipped applet
    if any(a not in SELF_CONTAINED for a in applets):
        return None  # its code may be compiled in for another applet
    if any(set(MAY_STAND_IN.get(a, ())) & set(ctx.applets) for a in applets):
        return None  # e.g. no "hush", but "sh" may be hush
    return _verdict(
        "absent",
        2,
        "high",
        fix,
        reason=f"applet {', '.join(applets)} is not in this busybox ({len(ctx.applets)} applets)",
    )


def judge_unused(component: Component, fix: FixData, ctx: UserlandContext) -> dict[str, Any] | None:
    own = [ctx.elves[p] for p in component.files if p in ctx.elves]
    if not own or any(e.executable or not e.soname for e in own):
        return None
    sonames = {e.soname for e in own if e.soname}
    own_paths = {e.path for e in own}
    users = sorted(p for p, e in ctx.elves.items() if p not in own_paths and e.needed & sonames)
    if users:
        return None
    if ctx.dlopen_users:
        return None
    return _verdict(
        "unused",
        1,
        "high",
        fix,
        reason=f"no file in the image links {', '.join(sorted(sonames))}, and none imports dlopen",
    )


def _function_index(analysis: BinaryAnalysis) -> dict[str, str]:
    return {f.name: f.address for f in analysis.functions if f.name}


def judge_library_functions(  # noqa: PLR0911
    component: Component, fix: FixData, ctx: UserlandContext
) -> dict[str, Any] | None:
    functions = list(fix.functions)
    if not functions:
        return None
    libs = [ctx.elves[p] for p in component.files if p in ctx.elves and not ctx.elves[p].executable]
    located: dict[str, Linkage] = {}
    for f in functions:
        for lib in libs:
            if f in lib.exports:
                located[f] = lib
                break
    missing = [f for f in functions if f not in located]
    if missing:
        return None  # internal (unnamed) code, or in an executable: can't be located
    importers = {
        f: sorted(p for p, e in ctx.elves.items() if p != lib.path and f in e.imports)
        for f, lib in located.items()
    }
    used = {f: who for f, who in importers.items() if who}
    if used:
        f, who = next(iter(sorted(used.items())))
        return _verdict(
            "reachable", 4, "high", fix, reason=f"{f} is imported by {', '.join(who[:3])}"
        )
    if ctx.dlsym_users:
        return _verdict(
            "undecided",
            None,
            None,
            fix,
            reason=f"{', '.join(ctx.dlsym_users[:3])} import dlsym, which can call any export",
        )
    details: dict[str, Any] = {}
    for f, lib in located.items():
        analysis = ctx.analyses.get(lib.sha256 or "")
        if analysis is None or analysis.status is not AnalysisStatus.OK:
            return _verdict("undecided", None, None, fix, reason=f"no call graph for {lib.path}")
        by_name = _function_index(analysis)
        used_exports = sorted(
            {name for p, e in ctx.elves.items() if p != lib.path for name in e.imports}
            & lib.exports
        )
        roots = {by_name[n] for n in used_exports if n in by_name}
        roots |= {
            fn.address for fn in analysis.functions if "init" in fn.roots or "entry" in fn.roots
        }
        reach = reachable(analysis, roots)
        address = by_name.get(f)
        if not reach.decided or address is None:
            return _verdict("undecided", None, None, fix, reason=f"{f} not found in the call graph")
        if address in reach.reachable:
            how = "only through an indirect call" if address in reach.via_indirect else "directly"
            return _verdict(
                "reachable",
                4,
                "medium",
                fix,
                reason=f"{f} in {lib.path} is reached {how} from the exports other files use",
            )
        details[f] = {
            "library": lib.path,
            "imported_exports": len(used_exports),
            "reachable_functions": len(reach.reachable),
        }
    return _verdict(
        "unreachable",
        3,
        "medium",
        fix,
        reason=(
            f"{', '.join(sorted(located))} is exported but imported by no file, and not reached "
            "from the exports other files import"
        ),
        functions=details,
    )


def judge(component: Component, fix: FixData, ctx: UserlandContext) -> dict[str, Any]:
    """The verdict for one (userland component, CVE) pair."""
    checks: list[Callable[[], dict[str, Any] | None]]
    if component.name == "openwrt":
        checks = [lambda: judge_openwrt(fix, ctx)]
    else:
        checks = [
            lambda: judge_parts(component, fix),
            lambda: judge_unused(component, fix, ctx),
            lambda: judge_busybox(fix, ctx) if component.name == "busybox" else None,
            lambda: judge_library_functions(component, fix, ctx),
        ]
    for check in checks:
        result = check()
        if result is not None:
            return result
    reason = {
        "none": "no fix data: no upstream fix diff and no function named in the description",
        "description": "the functions the description names can't be located by name",
        "fix_diff": "the changed functions are internal (unnamed in a stripped binary)",
    }[fix.source]
    return _verdict("undecided", None, None, fix, reason=reason)


def linkage_from(scans: Mapping[str, Any], paths: Mapping[str, str]) -> dict[str, Linkage]:
    """Linkage facts from the ELF reader's output, keyed by root-filesystem path."""
    from firmsift.binary.analysis import imports_exports  # noqa: PLC0415

    out: dict[str, Linkage] = {}
    for scan_path, rootfs_path in paths.items():
        scan = scans.get(scan_path)
        if scan is None or scan.error or scan.type not in ("exec", "dyn"):
            continue
        imports, exports = imports_exports(scan.dynsym)
        out[rootfs_path] = Linkage(
            path=rootfs_path,
            sha256=scan.sha256,
            soname=scan.soname,
            needed=frozenset(scan.needed),
            imports=frozenset(imports),
            exports=frozenset(exports),
            executable=scan.interpreter is not None or scan.type == "exec",
        )
    return out
