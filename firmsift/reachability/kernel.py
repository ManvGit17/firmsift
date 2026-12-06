"""Kernel tier (ADR 0008): is the code a kernel CVE's fix touched compiled into this image?

For the ``linux`` component the files come from the kernel CNA's record (vulns.git
``programFiles``) and are judged against the kernel source tree of the shipped version,
with the configuration rebuilt from OpenWrt's published config files and kmod definitions
(:func:`kernel_config`). For ``linux-backports`` (OpenWrt's wireless stack) the files are
judged against the backports tree OpenWrt built, where the shipped ``.ko`` files decide.

Only files shown not compiled for this image count against a CVE; a CVE is downgraded only
when every file its fix touched is (``not_built``), or when the files are missing from the
source and the kernel CNA itself lists this version as unaffected (``absent``).
"""

from __future__ import annotations

import posixpath
import re
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from firmsift.reachability.kbuild import Built, Config, Kbuild, parse_config

FileState = Literal["built", "not_built", "absent", "unknown"]
COMPILED = (".c", ".S")


@dataclass(frozen=True)
class FileFinding:
    path: str
    state: FileState
    reason: str
    symbols: tuple[str, ...] = ()
    modules: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"path": self.path, "state": self.state, "reason": self.reason}
        if self.symbols:
            out["config"] = list(self.symbols[:8])
        if self.modules:
            out["modules"] = list(self.modules)
        return out


def config_order(paths: Iterable[str], target: str) -> list[str]:
    """OpenWrt merges generic → target → subtarget config files (kconfig.pl)."""

    def rank(p: str) -> tuple[int, str]:
        if p.startswith("target/linux/generic/"):
            return 0, p
        if p.count("/") == 3 and p.startswith(f"target/linux/{target}/"):
            return 1, p
        return 2, p

    return sorted(paths, key=rank)


def kernel_config(owrt: Mapping[str, Any], tree: Mapping[str, Any]) -> Config:
    values = parse_config(
        owrt["configs"][p] for p in config_order(owrt["configs"], owrt.get("target", ""))
    )
    overrides: dict[str, set[str]] = defaultdict(set)
    for kmod in owrt.get("kmods", {}).values():
        for sym, value in kmod.get("kconfig", {}).items():
            overrides[sym].add(value)
    for sym in owrt.get("build_symbols", []):
        overrides[sym].add("unknown")
    return Config(
        values, {s: frozenset(v) for s, v in overrides.items()}, kconfig=tree.get("kconfig")
    )


def opaque_makefiles(patched: Iterable[str]) -> set[str]:
    """Makefiles an OpenWrt patch changes: FirmSift evaluates the unpatched text."""
    out = set()
    for p in patched:
        base = p.rsplit("/", 1)[-1]
        if base in ("Makefile", "Kbuild", "Platform") or base.startswith(("Makefile.", "Kbuild.")):
            out.add(p)
    return out


def normalise_module(name: str) -> str:
    return name.replace("-", "_")


def shipped_modules(paths: Iterable[str]) -> set[str]:
    """Module names of the ``.ko`` files in the image, ``-`` and ``_`` treated alike."""
    return {
        normalise_module(posixpath.basename(p)[: -len(".ko")]) for p in paths if p.endswith(".ko")
    }


# ------------------------------------------------------------------- CNA version data

_NUM = re.compile(r"^\d+(\.\d+)*$")


def _ver(text: str) -> tuple[int, ...] | None:
    return tuple(int(x) for x in text.split(".")) if _NUM.match(text) else None


def _le_pattern(v: tuple[int, ...], pattern: str) -> bool:
    """``lessThanOrEqual``: ``*``, ``4.14.*`` (anything in the series) or a version."""
    if pattern == "*":
        return True
    if pattern.endswith(".*"):
        prefix = _ver(pattern[:-2])
        return prefix is not None and v[: len(prefix)] == prefix
    bound = _ver(pattern)
    return bound is not None and v <= bound


def cna_status(entry: Mapping[str, Any], version: str) -> str:
    """What the kernel CNA's record says about ``version``: affected, unaffected or unknown."""
    v = _ver(version)
    if v is None:
        return "unknown"
    affected_from: list[tuple[int, ...]] = []
    for item in entry.get("versions", []):
        start = _ver(str(item.get("version", "")))
        if start is None:
            continue
        status = item.get("status")
        if "lessThan" in item:
            end = _ver(str(item["lessThan"]))
            inside = end is not None and start <= v < end
        elif "lessThanOrEqual" in item:
            inside = start <= v and _le_pattern(v, str(item["lessThanOrEqual"]))
        else:
            if status == "affected":
                affected_from.append(start)
            continue
        if inside and status == "unaffected":
            return "unaffected"
        if inside and status == "affected":
            return "affected"
    if any(start <= v for start in affected_from):
        return "affected"
    default = str(entry.get("default_status", "unknown"))
    return default if default in ("affected", "unaffected") else "unknown"


# ------------------------------------------------------------------------ the tier


def _not_compiled(ext: str) -> str:
    return f"{ext or 'extensionless'} file: not compiled on its own"


@dataclass
class KernelTier:
    """Everything the kernel tier needs for one job."""

    linux_version: str | None
    linux: Kbuild | None  # None: no reference data for this kernel
    linux_added: frozenset[str] = frozenset()  # files OpenWrt adds to the kernel tree
    backports_version: str | None = None
    backports: Kbuild | None = None
    backports_added: frozenset[str] = frozenset()
    modules: frozenset[str] = frozenset()  # shipped .ko names, normalised
    limits: list[str] = field(default_factory=list)

    def _module_finding(self, path: str, built: Built) -> FileFinding:
        shipped = [m for m in built.modules if normalise_module(m) in self.modules]
        if shipped:
            reason = f"module {shipped[0]}.ko is in the image"
            return FileFinding(path, "built", reason, built.symbols, built.modules)
        names = ", ".join(f"{m}.ko" for m in built.modules)
        reason = f"built only as {names}, not in the image"
        return FileFinding(path, "not_built", reason, built.symbols, built.modules)

    def linux_file(self, path: str, cna: str) -> FileFinding:  # noqa: PLR0911
        if self.linux is None:
            return FileFinding(path, "unknown", "no reference data for this kernel")
        outside = self.linux.outside_build(path)
        if outside:
            return FileFinding(path, "not_built", outside)
        ext = posixpath.splitext(path)[1]
        if ext not in COMPILED:
            return FileFinding(path, "unknown", _not_compiled(ext))
        if path not in self.linux.files:
            if path in self.linux_added:
                return FileFinding(path, "unknown", "added to the kernel by an OpenWrt patch")
            if cna == "unaffected":
                return FileFinding(
                    path,
                    "absent",
                    f"not in linux-{self.linux_version}, and the kernel CNA lists "
                    f"{self.linux_version} as unaffected",
                )
            return FileFinding(
                path, "unknown", f"not in linux-{self.linux_version}; it may have been renamed"
            )
        built = self.linux.file_state(path)
        if built.state == "y":
            return FileFinding(path, "built", "built in", built.symbols)
        if built.state == "m":
            return self._module_finding(path, built)
        if built.state == "n":
            return FileFinding(path, "not_built", built.reason, built.symbols)
        return FileFinding(path, "unknown", built.reason, built.symbols)

    def backports_file(self, path: str) -> FileFinding:
        if self.backports is None:
            return FileFinding(path, "unknown", "no reference data for this backports release")
        if path not in self.backports.files:
            if path in self.backports_added:
                return FileFinding(path, "unknown", "added to backports by an OpenWrt patch")
            return FileFinding(
                path,
                "not_built",
                f"not part of backports-{self.backports_version} (the kernel's own copy is "
                "judged under the linux component)",
            )
        ext = posixpath.splitext(path)[1]
        if ext not in COMPILED:
            return FileFinding(path, "unknown", _not_compiled(ext))
        built = self.backports.file_state(path)
        if not built.modules:
            return FileFinding(path, "unknown", built.reason, built.symbols)
        # Backports is built out of tree: everything in it is a module.
        return self._module_finding(path, built)

    def judge(self, component: str, entry: Mapping[str, Any] | None) -> dict[str, Any]:
        """The verdict for one (kernel component, CVE) pair."""
        if not entry or not entry.get("files"):
            return {
                "verdict": "undecided",
                "fix_source": "none",
                "evidence": {"reason": "no kernel CNA record naming the files the fix touched"},
            }
        version = self.linux_version or ""
        cna = cna_status(entry, version) if component == "linux" else "unknown"
        files = sorted(entry["files"])
        if component == "linux":
            findings = [self.linux_file(p, cna) for p in files]
        else:
            findings = [self.backports_file(p) for p in files]
        states = {f.state for f in findings}
        evidence: dict[str, Any] = {"files": [f.as_dict() for f in findings]}
        if component == "linux":
            evidence["cna_status"] = cna
        if "built" in states:
            return {
                "verdict": "present",
                "tier": 4,
                "confidence": "high",
                "fix_source": "kernel_files",
                "evidence": evidence,
            }
        if states <= {"not_built", "absent"}:
            verdict, tier = ("absent", 2) if states == {"absent"} else ("not_built", 1)
            return {
                "verdict": verdict,
                "tier": tier,
                "confidence": "high",
                "fix_source": "kernel_files",
                "evidence": evidence,
            }
        return {"verdict": "undecided", "fix_source": "kernel_files", "evidence": evidence}


def build_tier(
    owrt: Mapping[str, Any] | None,
    linux_tree: Mapping[str, Any] | None,
    backports_tree: Mapping[str, Any] | None,
    module_paths: Iterable[str],
    *,
    arch: str = "mips",
) -> KernelTier:
    if owrt is None or linux_tree is None:
        return KernelTier(None, None, limits=["no OpenWrt reference data: run `make refdata`"])
    opaque = opaque_makefiles(owrt.get("kernel_patched", []))
    linux = Kbuild(
        linux_tree["kbuild"],
        linux_tree["files"],
        kernel_config(owrt, linux_tree),
        arch=arch,
        opaque_paths=opaque,
    )
    backports = None
    if backports_tree is not None:
        backports = Kbuild(
            backports_tree["kbuild"],
            backports_tree["files"],
            Config({}),
            arch=arch,
            opaque_paths=opaque_makefiles(owrt.get("backports_patched", [])),
        )
    return KernelTier(
        linux_version=owrt.get("linux_version"),
        linux=linux,
        linux_added=frozenset(owrt.get("kernel_added", [])),
        backports_version=owrt.get("backports_version"),
        backports=backports,
        backports_added=frozenset(owrt.get("backports_added", [])),
        modules=frozenset(shipped_modules(module_paths)),
    )


def validate_exports(
    tier: KernelTier, exports: Mapping[str, Iterable[str]], image_names: Iterable[str]
) -> dict[str, Any]:
    """Check the reconstructed build against the names the shipped kernel exports.

    Only symbols exported from a single source file are used. A file the model calls built
    in should have its exports among the kernel's ``__ksymtab`` strings; a file it calls not
    built (or built only as a module that doesn't ship) should not. Files built as shipped
    modules are skipped: their exports live in the ``.ko``, not in the kernel image.
    """
    names = set(image_names)
    if tier.linux is None or not names:
        return {"status": "skipped", "reason": "no reference data or no exported names"}
    by_file: dict[str, set[str]] = defaultdict(set)
    for sym, where in exports.items():
        paths = list(where)
        if len(paths) == 1:
            by_file[paths[0]].add(sym)
    counts: dict[str, dict[str, int]] = {
        "built_in": {"seen": 0, "not_seen": 0},
        "not_built": {"seen": 0, "not_seen": 0},
    }
    disagree: list[dict[str, Any]] = []
    for path in sorted(by_file):
        built = tier.linux.file_state(path)
        if built.state == "y":
            kind = "built_in"
        elif built.state == "n" or (
            built.state == "m"
            and not any(normalise_module(m) in tier.modules for m in built.modules)
        ):
            kind = "not_built"
        else:
            continue
        seen = sorted(by_file[path] & names)
        counts[kind]["seen" if seen else "not_seen"] += 1
        if (kind == "built_in") != bool(seen) and len(disagree) < 50:
            disagree.append(
                {
                    "path": path,
                    "model": kind,
                    "exports": sorted(by_file[path])[:3],
                    "reason": built.reason[:120],
                }
            )
    agree = counts["built_in"]["seen"] + counts["not_built"]["not_seen"]
    total = agree + counts["built_in"]["not_seen"] + counts["not_built"]["seen"]
    return {
        "status": "ok",
        "image_names": len(names),
        "files": total,
        "counts": counts,
        "agreement": round(agree / total, 4) if total else None,
        "disagreements": disagree,
    }
