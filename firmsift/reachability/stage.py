"""The filter stage (ADR 0008): a verdict for every version-matched (component, CVE) pair.

:func:`decide` is pure: given the tiers' inputs it returns the verdicts. :func:`filter_job`
gathers those inputs for one job: the reference data on disk (``make refdata``), the ELF
reader's linkage facts for every userland ELF file, the name tables of the kernel image and
BusyBox (``strscan.py``), binary analysis's analyses and the NVD descriptions. Both run in the
sandbox, on the job's read-only volume.

Nothing here fails a job: missing reference data or a failed reader leaves the affected
pairs ``undecided`` and says why in ``summary.filter.limits``.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import time
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from firmsift.binary import ghidra
from firmsift.config import Settings
from firmsift.cve.feeds import FeedError, resolve_snapshot
from firmsift.cve.store import Snapshot
from firmsift.reachability import refdata
from firmsift.reachability.fixes import fix_data
from firmsift.reachability.kernel import KernelTier, build_tier, validate_exports
from firmsift.reachability.names import NamesError, scan_names
from firmsift.reachability.userland import (
    UserlandContext,
    installed_names,
    judge,
    linkage_from,
)
from firmsift.schemas import (
    DOWNGRADED,
    BinaryAnalysis,
    Component,
    CveMatch,
    FileKind,
    Job,
    JobFile,
    MatchKind,
    Verdict,
)
from firmsift.store import binaries
from firmsift.store.db import Conn
from firmsift.unpack.sandbox import Mount
from firmsift.unpack.unblob import OUT, job_labels, volume_name

log = logging.getLogger("firmsift.filter")

# Bump when a change to the tiers can change a verdict.
FILTER_VERSION = "2"  # 2: stricter BusyBox `absent` (hand-check)
FILTER_MODES = ("on", "off")
EVIDENCE = (MatchKind.EXACT, MatchKind.IN_RANGE)
KERNEL = refdata.KERNEL_COMPONENTS
ARCH = {"MIPS": "mips", "ARM": "arm", "AArch64": "arm64", "x86": "x86", "x86-64": "x86"}
ARCH["PowerPC"] = "powerpc"
# identification's banner method: "<version>: 'Linux version <version> ' in <extracted path>".
_KERNEL_BLOB = re.compile(r"^(?:[^':]*: )?'Linux version [^']*' in (.+)$")


@dataclass
class Inputs:
    """Everything :func:`decide` reads."""

    kernel: KernelTier
    vulns: Mapping[str, Any]  # CVE → the kernel CNA's record (refdata.index_vulns)
    userland: UserlandContext
    references: Mapping[str, Sequence[str]] = field(default_factory=dict)  # CVE → NVD URLs
    patches: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)  # URL → cache entry
    patch_dir: Path = Path()
    descriptions: Mapping[str, str] = field(default_factory=dict)  # CVE → NVD description


@dataclass
class Filtering:
    verdicts: list[Verdict]
    summary: dict[str, Any]
    # Facts read from the image along the way (kernel export names, BusyBox applets, arch,
    # shipped modules). Not stored; the evaluation (ADR 0009) reuses them.
    facts: dict[str, Any] = field(default_factory=dict)


def version_pairs(
    components: Iterable[Component], matches: Iterable[CveMatch]
) -> list[tuple[Component, str]]:
    """The (component, CVE) pairs the filter judges: those with version evidence."""
    by_ref = {c.bom_ref: c for c in components}
    pairs = {
        (m.bom_ref, m.cve_id) for m in matches if m.match_kind in EVIDENCE and m.bom_ref in by_ref
    }
    return [(by_ref[ref], cve) for ref, cve in sorted(pairs)]


def _verdict(component: Component, cve: str, result: Mapping[str, Any]) -> Verdict:
    return Verdict(
        bom_ref=component.bom_ref,
        component=component.name,
        cve_id=cve,
        verdict=result["verdict"],
        tier=result.get("tier"),
        confidence=result.get("confidence"),
        fix_source=result.get("fix_source", "none"),
        evidence=dict(result.get("evidence", {})),
        filter_version=FILTER_VERSION,
    )


def undecided(pairs: Iterable[tuple[Component, str]], reason: str) -> list[Verdict]:
    return [
        _verdict(c, cve, {"verdict": "undecided", "evidence": {"reason": reason}})
        for c, cve in pairs
    ]


def decide(pairs: Iterable[tuple[Component, str]], inputs: Inputs) -> list[Verdict]:
    out: list[Verdict] = []
    for component, cve in pairs:
        try:
            if component.name in KERNEL:
                result = inputs.kernel.judge(component.name, inputs.vulns.get(cve))
            else:
                fix = fix_data(
                    component.name,
                    inputs.references.get(cve, ()),
                    inputs.patches,
                    inputs.patch_dir,
                    inputs.descriptions.get(cve),
                )
                result = judge(component, fix, inputs.userland)
        except Exception as exc:  # one bad record must not sink the other pairs
            log.exception("filter: %s %s", component.name, cve)
            result = {
                "verdict": "undecided",
                "evidence": {"reason": f"filter error: {type(exc).__name__}: {exc}"},
            }
        out.append(_verdict(component, cve, result))
    return out


def summarise(
    verdicts: Sequence[Verdict], limits: Sequence[str] = (), **extra: Any
) -> dict[str, Any]:
    by_component: dict[str, Counter[str]] = defaultdict(Counter)
    for v in verdicts:
        by_component[v.component][v.verdict] += 1
    downgraded = sum(v.verdict in DOWNGRADED for v in verdicts)
    return {
        "filter_version": FILTER_VERSION,
        "pairs": len(verdicts),
        "downgraded": downgraded,
        "kept": len(verdicts) - downgraded,
        "downgraded_share": round(downgraded / len(verdicts), 4) if verdicts else None,
        "verdicts": dict(sorted(Counter(v.verdict for v in verdicts).items())),
        "tiers": dict(sorted(Counter(str(v.tier) for v in verdicts if v.tier).items())),
        "confidence": dict(sorted(Counter(v.confidence for v in verdicts if v.confidence).items())),
        "fix_source": dict(sorted(Counter(v.fix_source for v in verdicts).items())),
        "components": {c: dict(sorted(n.items())) for c, n in sorted(by_component.items())},
        "limits": list(limits),
        **extra,
    }


# ------------------------------------------------------------------- gathering


def kernel_blob(components: Iterable[Component]) -> str | None:
    """The extracted kernel image the ``linux`` version banner was read from."""
    for c in components:
        if c.name != "linux":
            continue
        for m in c.methods:
            found = _KERNEL_BLOB.match(m.value)
            if found:
                return found.group(1)
    return None


def _job_path(files: Iterable[JobFile], rootfs_paths: Iterable[str]) -> str | None:
    wanted = set(rootfs_paths)
    for f in files:
        if f.rootfs_path in wanted and f.kind is FileKind.BINARY:
            return f.path
    return None


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


def _descriptions(
    settings: Settings, matches: Sequence[CveMatch], cves: set[str]
) -> dict[str, str]:
    if not cves or not matches:
        return {}
    try:
        path = resolve_snapshot(settings.nvd_dir, matches[0].snapshot_id)
    except FeedError:
        path = None
    if path is None:
        return {}
    with Snapshot(path) as snap:
        return {r.id: r.description or "" for r in snap.cves(sorted(cves))}


@dataclass
class RefData:
    owrt: dict[str, Any] | None
    linux_tree: dict[str, Any] | None
    backports_tree: dict[str, Any] | None
    vulns: dict[str, Any]
    references: dict[str, list[str]]
    patches: dict[str, dict[str, Any]]
    limits: list[str]


def load_refdata(root: Path, want: refdata.Want, *, kernel: bool) -> RefData:  # noqa: PLR0912
    limits: list[str] = []
    owrt = linux_tree = backports_tree = None
    vulns: dict[str, Any] = {}
    if kernel:
        if want.openwrt_version is None:
            limits.append("kernel tier: no OpenWrt release version, so no build configuration")
        else:
            owrt = _load_json(refdata.openwrt_index_path(root, want.openwrt_version))
            if owrt is None:
                limits.append(
                    f"kernel tier: no reference data for OpenWrt {want.openwrt_version}: "
                    "run `make refdata`"
                )
            elif owrt.get("index_version") != refdata.OPENWRT_INDEX_VERSION:
                limits.append("kernel tier: OpenWrt reference data is stale: run `make refdata`")
                owrt = None
        for key in ("linux_tree", "backports_tree"):
            if owrt and owrt.get(key) and (root / owrt[key]).is_file():
                tree = refdata.read_json_gz(root / owrt[key])
                if key == "linux_tree":
                    linux_tree = tree
                else:
                    backports_tree = tree
            elif owrt:
                limits.append(f"kernel tier: {key.replace('_', ' ')} index missing")
        vindex = root / "vulns-index.json.gz"
        if vindex.is_file():
            vulns = refdata.read_json_gz(vindex)["cves"]
        else:
            limits.append("kernel tier: no kernel CNA records (vulns.git): run `make refdata`")
    references = _load_json(root / "nvd-refs.json") or {}
    patches = _load_json(root / "patches" / "index.json") or {}
    if want.userland_cves and not references:
        limits.append("userland: no NVD references for fix commits: run `make refdata`")
    return RefData(owrt, linux_tree, backports_tree, vulns, references, patches, limits)


def filter_job(  # noqa: PLR0915 - one linear recipe
    conn: Conn,
    job: Job,
    files: Sequence[JobFile],
    components: Sequence[Component],
    matches: Sequence[CveMatch],
    settings: Settings,
    *,
    ignore_dynamic_loading: bool = False,
) -> Filtering:
    """Judge every version-matched pair of a job whose extracted tree is still on its volume.

    ``ignore_dynamic_loading`` is for the evaluation's ablation only (ADR 0009); see
    :class:`UserlandContext`.
    """
    started = time.monotonic()
    pairs = version_pairs(components, matches)
    if not pairs:
        return Filtering([], summarise([], seconds=0.0))
    want = refdata.want_for_job(components, matches)
    has_kernel = any(c.name in KERNEL for c, _ in pairs)
    ref = load_refdata(settings.refdata_dir, want, kernel=has_kernel)
    limits = list(ref.limits)

    mount = Mount("volume", volume_name(job.id), OUT, readonly=True)
    root = f"{OUT}/extract"
    labels = job_labels(job.id)
    elf_files = [
        f for f in files if f.kind in (FileKind.BINARY, FileKind.LIBRARY) and f.rootfs_path
    ]
    timings: dict[str, float] = {}
    scans, timings["elfscan_seconds"] = ghidra.scan(
        f"firmsift-filter-elfscan-{job.id}",
        mount,
        root,
        [f.path for f in elf_files],
        settings,
        labels,
    )
    elves = linkage_from(scans, {f.path: str(f.rootfs_path) for f in elf_files})
    machines = Counter(s.machine for s in scans.values() if s.machine)
    arch = ARCH.get(machines.most_common(1)[0][0], "") if machines else ""

    by_name = {c.name: c for c in components}
    busybox = by_name.get("busybox")
    busybox_path = _job_path(files, busybox.files) if busybox else None
    blob = kernel_blob(components) if has_kernel else None
    name_paths = [p for p in (busybox_path, blob) if p]
    tables = {}
    try:
        tables = scan_names(
            f"firmsift-filter-names-{job.id}", mount, root, name_paths, settings, labels
        )
    except NamesError as exc:
        limits.append(f"name tables unavailable: {exc}")
    applets = tables[busybox_path].applets if busybox_path in tables else None
    if busybox and applets is None:
        limits.append("busybox: no applet table found; applet checks skipped")

    analyses: dict[str, BinaryAnalysis] = {}
    for e in elves.values():
        if e.sha256 and not e.executable and e.sha256 not in analyses:
            found = binaries.latest(conn, e.sha256)
            if found is not None:
                analyses[e.sha256] = found
    modules = [f.rootfs_path or f.path for f in files if f.kind is FileKind.KERNEL_MODULE]
    tier = build_tier(ref.owrt, ref.linux_tree, ref.backports_tree, modules, arch=arch or "mips")
    if not arch and has_kernel:
        limits.append("kernel tier: architecture unknown; assumed mips")
    limits += tier.limits

    validation: dict[str, Any] = {"status": "skipped", "reason": "no kernel image found"}
    if blob and blob in tables and ref.linux_tree is not None:
        validation = validate_exports(
            tier, ref.linux_tree.get("exports", {}), tables[blob].symbol_names
        )

    userland_cves = {cve for c, cve in pairs if c.name not in KERNEL}
    try:
        descriptions = _descriptions(settings, matches, userland_cves)
    except (sqlite3.Error, ValueError) as exc:
        descriptions = {}
        limits.append(f"NVD descriptions unavailable: {exc}")
    ctx = UserlandContext(
        elves=elves,
        analyses=analyses,
        applets=applets,
        installed=installed_names(components),
        ignore_dynamic_loading=ignore_dynamic_loading,
    )
    inputs = Inputs(
        kernel=tier,
        vulns=ref.vulns,
        userland=ctx,
        references=ref.references,
        patches=ref.patches,
        patch_dir=settings.refdata_dir / "patches",
        descriptions=descriptions,
    )
    verdicts = decide(pairs, inputs)
    timings["seconds"] = round(time.monotonic() - started, 2)
    facts = {
        "kernel_symbols": sorted(tables[blob].symbol_names) if blob and blob in tables else None,
        "applets": applets,
        "arch": arch or None,
        "modules": sorted(modules),
        "linux_version": tier.linux_version,
        "backports_version": tier.backports_version,
    }
    return Filtering(
        verdicts,
        summarise(
            verdicts,
            limits,
            kernel_validation=validation,
            reference={
                "openwrt": (ref.owrt or {}).get("commit"),
                "linux": tier.linux_version,
                "backports": tier.backports_version,
                "arch": arch or None,
            },
            userland={
                "elf_files": len(elves),
                "analyses": len(analyses),
                "applets": None if applets is None else len(applets),
                "dlopen_users": len(ctx.dlopen_users),
                "dlsym_users": len(ctx.dlsym_users),
            },
            **timings,
        ),
        facts,
    )


def run_filter(
    conn: Conn,
    job: Job,
    files: Sequence[JobFile],
    components: Sequence[Component],
    matches: Sequence[CveMatch],
    settings: Settings,
) -> Filtering:
    """:func:`filter_job`, but an error leaves every pair ``undecided`` instead of raising."""
    pairs = version_pairs(components, matches)
    if settings.filter_mode == "off":
        return Filtering([], {"mode": "off"})
    try:
        result = filter_job(conn, job, files, components, matches, settings)
    except Exception as exc:
        log.exception("job %s: filter failed", job.id)
        conn.rollback()
        why = f"filter failed: {type(exc).__name__}: {exc}"
        return Filtering(undecided(pairs, why), summarise(undecided(pairs, why), [why]))
    # The filter only reads; end its implicit transaction so the caller's
    # ``conn.transaction()`` is a real transaction, not a savepoint inside this one.
    conn.commit()
    result.summary["mode"] = "on"
    return result


# ------------------------------------------------------------------- reporting

FILTERED_FIELDS = (
    "component",
    "version",
    "cve",
    "match_kind",
    "cvss_score",
    "severity",
    "verdict",
    "kept",
    "tier",
    "confidence",
    "fix_source",
    "why",
    "bom_ref",
)


def headline(v: Verdict) -> str:
    """One line on why: the tier's reason, or the kernel files' states."""
    ev = v.evidence
    if "reason" in ev:
        return str(ev["reason"])
    files = ev.get("files") or []
    if not files:
        return ""
    states = Counter(f.get("state") for f in files)
    first = next((f for f in files if f.get("state") != "unknown"), files[0])
    counts = ", ".join(f"{n} {s}" for s, n in sorted(states.items()))
    return f"{len(files)} file(s): {counts}; {first.get('path')}: {first.get('reason')}"


def filtered_rows(matches: Sequence[CveMatch], verdicts: Sequence[Verdict]) -> list[dict[str, str]]:
    by_pair = {(v.bom_ref, v.cve_id): v for v in verdicts}
    rows = []
    for m in matches:
        v = by_pair.get((m.bom_ref, m.cve_id))
        rows.append(
            {
                "component": m.component,
                "version": m.version or "",
                "cve": m.cve_id,
                "match_kind": m.match_kind.value,
                "cvss_score": "" if m.cvss_score is None else f"{m.cvss_score:.1f}",
                "severity": m.severity or "",
                "verdict": v.verdict if v else "",
                "kept": "false" if v and v.downgraded else "true",
                "tier": "" if v is None or v.tier is None else str(v.tier),
                "confidence": (v.confidence or "") if v else "",
                "fix_source": v.fix_source if v else "",
                "why": headline(v) if v else "no verdict: no version evidence",
                "bom_ref": m.bom_ref,
            }
        )
    return sorted(rows, key=lambda r: (r["component"], r["bom_ref"], r["cve"]))
