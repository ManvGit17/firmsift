"""Ground-truth labels for one image's version-matched CVEs (ADR 0009). Pure functions.

Two independent questions, answered per (component, CVE) pair and then per unique CVE:

1. **Shipped?** Is the code the CVE's fix touched in this image?
   - Kernel: build truth from the release's own artefacts (:mod:`buildtruth`).
   - Userland: a hand-checked row in ``eval/groundtruth/userland-parts.csv`` where the
     filter judged a part of the component. Otherwise the component's files are in the
     image (``component`` truth). U-Boot and the ``openwrt`` project component are the
     exception (``UMBRELLA``): the image holds only part of what their CVEs can hit, so
     their pairs without a row are unknown.
2. **Present in this version, and fixed later?** This is version-diff truth.
   - Kernel: the kernel CNA's own version data (vulns.git) at this kernel version and at
     the kernel of each later corpus release.
   - Userland: the later corpus image's own match list, for the same component. NVD's
     ranges are the only version data there.

A **positive** (a real vulnerability, the recall set) is a CVE with a pair that is shipped,
affected in this version and fixed in a later release. A **negative** (a false positive of
plain SBOM matching) is a CVE every pair of which is not shipped, or not affected in this
version per the CNA. Everything else is counted, but is in neither set.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from firmsift.reachability.kbuild import Kbuild
from firmsift.reachability.kernel import cna_status, normalise_module

Shipped = Literal["shipped", "not_shipped", "unknown"]
Tri = Literal["yes", "no", "unknown"]
Label = Literal["positive", "negative", "shipped_other", "unknown"]
KERNEL = ("linux", "linux-backports")
COMPILED = (".c", ".S")
# Components whose files in the image are only part of what the CVE can hit: without a
# hand-checked row (userland-parts.csv) their pairs are unknown, never "shipped".
UMBRELLA = {
    "u-boot": "only U-Boot's environment tools ship; which part the CVE hits needs its fix",
    "openwrt": "the OpenWrt project ships many packages; which one the CVE hits needs its fix",
}


@dataclass(frozen=True)
class FileTruth:
    path: str
    state: Shipped
    why: str


@dataclass(frozen=True)
class PairTruth:
    component: str
    cve: str
    shipped: Shipped
    affected_here: Tri  # this version is affected (kernel: CNA; userland: NVD matched it)
    fixed_later: Tri
    source: str  # dwarf | config | hand | component | none
    why: str


@dataclass(frozen=True)
class CveTruth:
    cve: str
    label: Label
    shipped: Shipped
    fixed_later: Tri
    source: str
    why: str
    pairs: tuple[PairTruth, ...] = ()


# ------------------------------------------------------------------ kernel: per file


def _module_hits(path: str, tree: str, modules: Mapping[str, Mapping[str, Any]]) -> list[str]:
    return sorted(
        name
        for name, m in modules.items()
        if m.get("tree") in (tree, "mixed") and path in m.get("files", ())
    )


_MAKE_ASSIGN = re.compile(r"^([\w-]+)-(y|objs|\$\(CONFIG_\w+\))\s*[:+]?=(.*)$")
_OBJ_ASSIGN = re.compile(r"^obj-(?:y|m|\$\(CONFIG_\w+\))\s*[:+]?=(.*)$")


def _make_lines(text: str) -> list[str]:
    """Makefile lines with ``\\`` continuations joined and comments dropped."""
    out: list[str] = []
    buf = ""
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        out.append((buf + line).strip())
        buf = ""
    if buf:
        out.append(buf.strip())
    return out


def kbuild_role(path: str, makefiles: Mapping[str, str]) -> tuple[str, list[str]]:
    """How ``dir/x.c`` enters the build, from its directory's Makefile (or Kbuild).

    Returns ``("object", [])`` when ``x.o`` is listed in ``obj-*``; ``("part", siblings)``
    when it is an unconditional part of a composite (``name-y``/``name-objs``; siblings:
    the composite's other unconditional ``.c`` files); ``("conditional", [])`` when it is
    a part only under a ``CONFIG`` (``name-$(CONFIG_X)``); ``("none", [])`` when no list
    names it (the file may
    be ``#include``d into another unit, as ``kernel/sched/build_utility.c`` does);
    ``("unknown", [])`` when the directory has no Makefile in the index.
    """
    directory, name = posixpath.split(path)
    stem = posixpath.splitext(name)[0]
    text = makefiles.get(posixpath.join(directory, "Makefile")) or makefiles.get(
        posixpath.join(directory, "Kbuild")
    )
    if text is None:
        return "unknown", []
    composites: dict[str, list[str]] = {}
    conditional = False
    in_obj = False
    for line in _make_lines(text):
        if m := _OBJ_ASSIGN.match(line):
            if f"{stem}.o" in m.group(1).split():
                in_obj = True
        elif m := _MAKE_ASSIGN.match(line):
            words = [w for w in m.group(3).split() if w.endswith(".o")]
            if m.group(2).startswith("$("):
                conditional = conditional or f"{stem}.o" in words
            else:
                composites.setdefault(m.group(1), []).extend(words)
    for objs in composites.values():
        if f"{stem}.o" in objs:
            siblings = sorted(
                posixpath.join(directory, o[:-2] + ".c") for o in objs if o != f"{stem}.o"
            )
            return "part", siblings
    if conditional:
        return "conditional", []
    return ("object", []) if in_obj else ("none", [])


def dwarf_file(  # noqa: PLR0911, PLR0912 - one return per kind of evidence
    path: str,
    component: str,
    index: Mapping[str, Any],
    image_modules: frozenset[str],
    backports_files: frozenset[str] | None = None,
    makefiles: Mapping[str, str] | None = None,
) -> FileTruth:
    """One file against DWARF truth: built in, in a shipped module, or not compiled.

    Only ``.c`` files can be shown not compiled: an assembler file may have been built
    without debug information, so a ``.S`` file with no compile unit is unknown. Headers
    and other files are never compiled on their own: unknown.

    A ``.c`` file with no compile unit of its own is checked against its directory's
    Makefile (``makefiles``, the tree's Kbuild files): if no object list names it, another
    unit may ``#include`` it (a unity build), so it is unknown; if it is one part of a
    composite object another part of which was compiled, the composite was linked whole,
    so it shipped wherever that part did.
    """
    ext = posixpath.splitext(path)[1]
    if ext not in COMPILED:
        return FileTruth(path, "unknown", f"{ext or 'extensionless'} file: not compiled on its own")
    modules: Mapping[str, Mapping[str, Any]] = index.get("modules", {})
    if component == "linux":
        if path in set(index.get("builtin", ())):
            return FileTruth(path, "shipped", "compile unit of vmlinux")
        hits = _module_hits(path, "linux", modules)
    else:
        hits = _module_hits(path, "backports", modules)
        if not hits and backports_files is not None and path not in backports_files:
            return FileTruth(path, "not_shipped", "not part of the backports tree OpenWrt built")
    shipped = [h for h in hits if normalise_module(h) in image_modules]
    if shipped:
        return FileTruth(path, "shipped", f"compile unit of {shipped[0]}.ko, which is in the image")
    if hits:
        names = ", ".join(f"{h}.ko" for h in hits)
        return FileTruth(path, "not_shipped", f"compile unit only of {names}, not in the image")
    if ext == ".S":
        return FileTruth(path, "unknown", "no compile unit (assembler may lack debug info)")
    if makefiles is not None:
        role, siblings = kbuild_role(path, makefiles)
        if role in ("none", "unknown"):
            why = "no Kbuild object list names it (may be #included by another unit)"
            if role == "unknown":
                why = "its directory's Makefile is not in the tree index"
            return FileTruth(path, "unknown", f"no compile unit of its own; {why}")
        if role == "part":
            for sib in siblings:
                # A compiled sibling locates the composite: built in, or in a given .ko.
                t = dwarf_file(sib, component, index, image_modules, backports_files, None)
                compiled = t.state == "shipped" or t.why.startswith("compile unit only of")
                if compiled:
                    return FileTruth(
                        path, t.state, f"part of the same composite object as {sib}: {t.why}"
                    )
    where = "vmlinux or any module" if component == "linux" else "any backports module"
    return FileTruth(path, "not_shipped", f"no compile unit in {where}")


class _CompleteConfig(dict[str, str]):
    """A real ``.config``: a symbol it doesn't list is not set (``n``)."""

    def get(self, key: str, default: str | None = None) -> str:  # type: ignore[override]
        return super().get(key, "n")

    def __missing__(self, key: str) -> str:
        return "n"


def config_kbuild(
    linux_tree: Mapping[str, Any], config: Mapping[str, str], arch: str, opaque: Iterable[str]
) -> Kbuild:
    """FirmSift's Kbuild evaluator, run on the release's **real** ``.config``."""
    from firmsift.reachability.kbuild import Config  # noqa: PLC0415 - keep import local

    return Kbuild(
        linux_tree["kbuild"],
        linux_tree["files"],
        Config(_CompleteConfig(config), {}, kconfig=None),
        arch=arch,
        opaque_paths=set(opaque),
    )


def config_file(  # noqa: PLR0911 - one return per kind of evidence
    path: str,
    component: str,
    kb: Kbuild | None,
    image_modules: frozenset[str],
    backports_files: frozenset[str] | None,
    linux_added: frozenset[str] = frozenset(),
) -> FileTruth:
    """One file against config truth (19.07.10: the SDK's real ``.config``)."""
    ext = posixpath.splitext(path)[1]
    if ext not in COMPILED:
        return FileTruth(path, "unknown", f"{ext or 'extensionless'} file: not compiled on its own")
    if component != "linux":
        if backports_files is not None and path not in backports_files:
            return FileTruth(path, "not_shipped", "not part of the backports tree OpenWrt built")
        return FileTruth(path, "unknown", "the SDK has no backports configuration")
    if kb is None:
        return FileTruth(path, "unknown", "no kernel source index")
    if path not in kb.files:
        if path in linux_added:
            return FileTruth(path, "unknown", "added by an OpenWrt patch")
        return FileTruth(path, "not_shipped", "not in this kernel's source tree")
    built = kb.file_state(path)
    if built.state == "y":
        return FileTruth(path, "shipped", "built in under the real .config")
    if built.state == "n":
        return FileTruth(path, "not_shipped", f"not built under the real .config: {built.reason}")
    if built.state == "m":
        shipped = [m for m in built.modules if normalise_module(m) in image_modules]
        if shipped:
            return FileTruth(path, "shipped", f"module {shipped[0]}.ko is in the image")
        names = ", ".join(f"{m}.ko" for m in built.modules) or "a module"
        return FileTruth(path, "not_shipped", f"built only as {names}, not in the image")
    return FileTruth(path, "unknown", f"Kbuild evaluator undecided: {built.reason}")


def combine(files: Sequence[FileTruth]) -> tuple[Shipped, str]:
    """Any shipped file ships the pair; all not shipped means not shipped; else unknown."""
    if not files:
        return "unknown", "no files"
    for f in files:
        if f.state == "shipped":
            return "shipped", f"{f.path}: {f.why}"
    if all(f.state == "not_shipped" for f in files):
        return "not_shipped", "; ".join(f"{f.path}: {f.why}" for f in files[:3])
    unknown = next(f for f in files if f.state == "unknown")
    return "unknown", f"{unknown.path}: {unknown.why}"


# ------------------------------------------------------------- version-diff truth


@dataclass(frozen=True)
class Later:
    """One later corpus release, as the version-diff truth sees it."""

    release: str
    versions: Mapping[str, str]  # component name → version in that image
    matched: Mapping[str, frozenset[str]]  # component name → version-matched CVEs


def kernel_fixed_later(
    component: str,
    cve: str,
    entry: Mapping[str, Any] | None,
    version: str,
    later: Sequence[Later],
) -> tuple[Tri, Tri, str]:
    """``(affected_here, fixed_later, why)`` for a kernel pair, from the CNA's versions.

    Falls back to the later image's own NVD match list when the CNA has no record (or no
    version data) for this CVE.
    """
    here = cna_status(entry, version) if entry else "unknown"
    affected: Tri = {"affected": "yes", "unaffected": "no"}.get(here, "unknown")  # type: ignore[assignment]
    present = [lt for lt in later if component in lt.versions]
    if not present:
        return affected, "unknown", "no later corpus release ships this component"
    for lt in present:
        status = cna_status(entry, lt.versions[component]) if entry else "unknown"
        if status == "unaffected":
            return affected, "yes", f"CNA: {lt.versions[component]} ({lt.release}) unaffected"
    if entry and all(cna_status(entry, lt.versions[component]) == "affected" for lt in present):
        return affected, "no", "CNA: every later corpus kernel still affected"
    for lt in present:
        if cve not in lt.matched.get(component, frozenset()):
            return affected, "yes", f"NVD: {lt.release} no longer matches"
    return affected, "no", "NVD: every later corpus release still matches"


def userland_fixed_later(component: str, cve: str, later: Sequence[Later]) -> tuple[Tri, str]:
    present = [lt for lt in later if component in lt.versions]
    if not present:
        return "unknown", "no later corpus release ships this component"
    for lt in present:
        if cve not in lt.matched.get(component, frozenset()):
            return "yes", f"{lt.release} ships {component} {lt.versions[component]}, not matched"
    return "no", "every later corpus release still matches"


# --------------------------------------------------------------------- per pair


@dataclass
class ImageTruthInputs:
    """Everything :func:`label_image` needs for one image."""

    kind: str  # "dwarf", "config" or "none"
    build: Mapping[str, Any] | None
    image_modules: frozenset[str]
    vulns: Mapping[str, Mapping[str, Any]]
    versions: Mapping[str, str]  # component name → version in this image
    later: Sequence[Later] = ()
    linux_kbuild: Kbuild | None = None  # config truth only
    linux_added: frozenset[str] = frozenset()
    backports_files: frozenset[str] | None = None
    hand: Mapping[tuple[str, str], tuple[Shipped, str]] = field(default_factory=dict)
    # component → {tree path: Makefile text}, from the kernel/backports tree index
    makefiles: Mapping[str, Mapping[str, str]] = field(default_factory=dict)


def kernel_pair(component: str, cve: str, inp: ImageTruthInputs) -> PairTruth:
    entry = inp.vulns.get(cve)
    version = inp.versions.get(component, "")
    # For linux-backports the version is the backports release, which tracks the kernel its
    # wireless code came from, so the CNA's kernel versions apply to it the same way.
    affected, fixed, fwhy = kernel_fixed_later(component, cve, entry, version, inp.later)
    if not entry or not entry.get("files"):
        return PairTruth(
            component,
            cve,
            "unknown",
            affected,
            fixed,
            "none",
            "no kernel CNA record naming the files the fix touched",
        )
    files = sorted(entry["files"])
    if inp.kind == "dwarf" and inp.build is not None:
        found = [
            dwarf_file(
                p,
                component,
                inp.build,
                inp.image_modules,
                inp.backports_files,
                inp.makefiles.get(component),
            )
            for p in files
        ]
    elif inp.kind == "config":
        found = [
            config_file(
                p,
                component,
                inp.linux_kbuild,
                inp.image_modules,
                inp.backports_files,
                inp.linux_added,
            )
            for p in files
        ]
    else:
        return PairTruth(component, cve, "unknown", affected, fixed, "none", "no build truth")
    state, why = combine(found)
    return PairTruth(component, cve, state, affected, fixed, inp.kind, f"{why} | {fwhy}")


def userland_pair(component: str, cve: str, inp: ImageTruthInputs) -> PairTruth:
    fixed, fwhy = userland_fixed_later(component, cve, inp.later)
    if (component, cve) in inp.hand:
        state, why = inp.hand[(component, cve)]
        return PairTruth(component, cve, state, "yes", fixed, "hand", f"{why} | {fwhy}")
    if component in UMBRELLA:
        return PairTruth(
            component, cve, "unknown", "yes", fixed, "none", f"{UMBRELLA[component]} | {fwhy}"
        )
    return PairTruth(
        component,
        cve,
        "shipped",
        "yes",
        fixed,
        "component",
        f"{component}'s files are in the image | {fwhy}",
    )


def label_pairs(pairs: Iterable[tuple[str, str]], inp: ImageTruthInputs) -> list[PairTruth]:
    return [
        kernel_pair(c, cve, inp) if c in KERNEL else userland_pair(c, cve, inp)
        for c, cve in sorted(set(pairs))
    ]


def label_cve(cve: str, pairs: Sequence[PairTruth]) -> CveTruth:
    """One unique CVE from its pairs (a kernel CVE usually has a linux and a backports pair)."""
    positive = [
        p
        for p in pairs
        if p.shipped == "shipped" and p.affected_here != "no" and p.fixed_later == "yes"
    ]
    not_real = [p for p in pairs if p.shipped == "not_shipped" or p.affected_here == "no"]
    shipped = [p for p in pairs if p.shipped == "shipped" and p.affected_here != "no"]
    fixed: Tri = (
        "yes"
        if any(p.fixed_later == "yes" for p in pairs)
        else ("no" if pairs and all(p.fixed_later == "no" for p in pairs) else "unknown")
    )
    sources = ",".join(sorted({p.source for p in pairs}))
    if positive:
        p = positive[0]
        return CveTruth(cve, "positive", "shipped", "yes", sources, p.why, tuple(pairs))
    if pairs and len(not_real) == len(pairs):
        p = not_real[0]
        why = (
            p.why if p.shipped == "not_shipped" else f"CNA: not affected in this version | {p.why}"
        )
        return CveTruth(cve, "negative", "not_shipped", fixed, sources, why, tuple(pairs))
    if shipped:
        p = shipped[0]
        return CveTruth(cve, "shipped_other", "shipped", fixed, sources, p.why, tuple(pairs))
    first = pairs[0].why if pairs else ""
    return CveTruth(cve, "unknown", "unknown", fixed, sources, first, tuple(pairs))


def label_image(pairs: Iterable[tuple[str, str]], inp: ImageTruthInputs) -> dict[str, CveTruth]:
    by_cve: dict[str, list[PairTruth]] = {}
    for p in label_pairs(pairs, inp):
        by_cve.setdefault(p.cve, []).append(p)
    return {cve: label_cve(cve, ps) for cve, ps in sorted(by_cve.items())}
