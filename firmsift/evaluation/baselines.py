"""The four baselines of the Phase 6 report (ADR 0009, PLAN.md section 4, Phase 6).

1. **Syft → Grype as shipped**: Syft's SBOM of the image's root filesystem, matched by
   Grype against its own database. Run in the pinned containers, offline.
2. **FirmSift, no filter**: every CVE FirmSift's identification and NVD matching give with
   version evidence (``exact`` + ``in_range``). This is the Phase 3 baseline.
3. **EMBA-style**: a reimplementation, from EMBA v2.0.5's source, of its two verifier
   modules, applied to baseline 2. It is *not* EMBA:
   - S26 (``modules/S26_kernel_vuln_verifier.sh``, lines 378-445 and 503-545): source
     paths are taken from the NVD description (space-separated tokens ending ``.c``,
     ``.h`` or ``.S``; a bare file name is looked up by name in the kernel tree). A path
     under another ``arch/`` is skipped. A path not in the tree "is not vulnerable". A path
     in the tree is **verified** when the file contains ``EXPORT_SYMBOL(x)`` for some
     symbol ``x`` the firmware's kernel or modules define. The compile dry-run needs the
     image's kernel config, which these images don't carry (EMBA has the same limit).
   - S118 (``modules/S118_busybox_verifier.sh``, lines 258-272): a BusyBox CVE is
     **verified** when the description contains `` <applet> `` for an applet compiled
     into the binary (the ``which`` special case included).

   EMBA marks CVEs verified; it drops none. The report gives two readings: *verified
   only* (what EMBA highlights) and *EMBA's negatives* (drop a kernel CVE only when every
   path its description names is missing from the tree or under another architecture,
   which EMBA logs as "not vulnerable").
4. **FirmSift's reachability filter**: a CVE is kept unless every one of its pairs is
   downgraded (ADR 0008).
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")

# ------------------------------------------------------------------------ Grype


@dataclass(frozen=True)
class GrypeResult:
    cves: dict[str, list[str]]  # CVE → sorted "package version" strings
    db_built: str
    db_schema: str
    matches: int


def parse_grype(text: str) -> GrypeResult:
    """Grype's ``-o json``: every CVE id, its own or a related one (GHSA → CVE)."""
    data = json.loads(text)
    cves: dict[str, set[str]] = {}
    matches = data.get("matches", []) or []
    for m in matches:
        art = m.get("artifact", {}) or {}
        pkg = f"{art.get('name', '?')} {art.get('version', '?')}"
        ids = [str((m.get("vulnerability") or {}).get("id", ""))]
        ids += [str(r.get("id", "")) for r in m.get("relatedVulnerabilities", []) or []]
        for i in ids:
            if CVE_RE.match(i):
                cves.setdefault(i, set()).add(pkg)
    db = (data.get("descriptor") or {}).get("db") or {}
    status = db.get("status", db) if isinstance(db, dict) else {}
    return GrypeResult(
        cves={k: sorted(v) for k, v in sorted(cves.items())},
        db_built=str(status.get("built", "")),
        db_schema=str(status.get("schemaVersion", status.get("schema_version", ""))),
        matches=len(matches),
    )


# ------------------------------------------------------------------ EMBA-style S26

_PATH_TOKEN = re.compile(r"^.*\.[chS]$")


def s26_paths(description: str) -> list[str]:
    """S26's path extraction (line 386), on one NVD description."""
    out: list[str] = []
    for token in description.split(" "):
        t = token.rstrip("\\")
        if not _PATH_TOKEN.match(t):
            continue
        t = re.sub(r"CVE-[0-9]+-[0-9]+:[0-9].*:", "", t)
        t = re.sub(r"CVE-[0-9]+-[0-9]+:null.*:", "", t)
        t = t.removeprefix("(").removesuffix(")").removesuffix(",").removesuffix(".")
        t = t.split(":", 1)[0]
        if t and "*" not in t:
            out.append(t)
    return out


@dataclass(frozen=True)
class S26Result:
    verified: bool
    paths: tuple[str, ...]  # resolved paths in the tree
    named: int  # tokens the description named
    not_found: int  # named paths that are not in the tree
    other_arch: int

    @property
    def emba_negative(self) -> bool:
        """Every named path is missing from the tree or for another architecture."""
        return self.named > 0 and not self.paths

    @property
    def why(self) -> str:
        if self.verified:
            return "verified: a named file exports a symbol the firmware defines"
        if not self.named:
            return "no source path in the description"
        if self.emba_negative:
            return "named paths not in the kernel tree or for another architecture"
        return "named file(s) export no symbol the firmware defines"


def s26(
    description: str,
    tree_files: Sequence[str] | frozenset[str],
    by_basename: Mapping[str, Sequence[str]],
    file_exports: Mapping[str, Iterable[str]],
    firmware_symbols: frozenset[str],
    arch: str,
) -> S26Result:
    files = tree_files if isinstance(tree_files, frozenset) else frozenset(tree_files)
    named = s26_paths(description)
    resolved: list[str] = []
    not_found = other_arch = 0
    candidates: list[str] = []
    for p in named:
        candidates.append(p)
        if "/" not in p:
            candidates.extend(by_basename.get(p, ()))
    for p in dict.fromkeys(candidates):
        if p not in files:
            if "/" in p:
                not_found += 1
            continue
        if p.startswith("arch/") and not p.startswith(f"arch/{arch}/"):
            other_arch += 1
            continue
        resolved.append(p)
    verified = any(firmware_symbols.intersection(file_exports.get(p, ())) for p in resolved)
    return S26Result(verified, tuple(resolved), len(named), not_found, other_arch)


# ------------------------------------------------------------------ EMBA-style S118


def s118_verified(description: str, applets: Iterable[str]) -> list[str]:
    """Applets of the binary that S118 finds in the description (`` <applet> ``)."""
    hits = []
    for a in sorted(set(applets)):
        if a == "which" and f", {a} " in description:
            continue
        if f" {a} " in description:
            hits.append(a)
    return hits


# ---------------------------------------------------------------- the baselines


@dataclass(frozen=True)
class EmbaDecision:
    cve: str
    verified: bool
    negative: bool  # EMBA's own "not vulnerable" (kernel paths missing / other arch)
    why: str


def emba_decisions(
    cve_components: Mapping[str, set[str]],
    descriptions: Mapping[str, str],
    *,
    kernel: Mapping[str, Any] | None,
    applets: Iterable[str] | None,
) -> dict[str, EmbaDecision]:
    """One decision per CVE FirmSift matched (baseline 2's universe).

    ``kernel`` holds ``files``, ``by_basename``, ``exports`` (file → symbols), ``symbols``
    (the firmware's kernel and module symbol names) and ``arch``. A CVE that is neither a
    kernel nor a BusyBox CVE is outside both modules and passes through verified=None:
    both readings keep it.
    """
    out: dict[str, EmbaDecision] = {}
    applet_set = list(applets or [])
    for cve, comps in sorted(cve_components.items()):
        desc = descriptions.get(cve, "")
        if comps & {"linux", "linux-backports"} and kernel is not None:
            r = s26(
                desc,
                kernel["files"],
                kernel["by_basename"],
                kernel["exports"],
                kernel["symbols"],
                kernel["arch"],
            )
            out[cve] = EmbaDecision(cve, r.verified, r.emba_negative, f"S26: {r.why}")
        elif "busybox" in comps and applets is not None:
            hits = s118_verified(desc, applet_set)
            why = f"S118: applet {hits[0]} named" if hits else "S118: no compiled applet named"
            out[cve] = EmbaDecision(cve, bool(hits), False, why)
        else:
            out[cve] = EmbaDecision(cve, True, False, "outside S26/S118: kept as listed")
    return out


def file_exports_index(exports: Mapping[str, Iterable[str]]) -> dict[str, set[str]]:
    """The tree index's ``symbol → files`` inverted to ``file → symbols``."""
    out: dict[str, set[str]] = {}
    for sym, files in exports.items():
        for f in files:
            out.setdefault(f, set()).add(sym)
    return out


def basename_index(files: Iterable[str]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for f in files:
        out.setdefault(f.rsplit("/", 1)[-1], []).append(f)
    return out
