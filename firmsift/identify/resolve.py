"""Evidence (``IdentifyOutput``) + catalog -> components with versions, CPEs and confidence.

Runs on the host, on scanner output that has already been validated. The confidence scale
is fixed and documented in ADR 0005:

==========================================================  ==========
evidence                                                    confidence
==========================================================  ==========
package DB release version, and a banner agrees             1.0
package DB release version, no banner                       0.9
package DB and banner disagree (DB kept, conflict flagged)  0.6
banner only (no package DB entry)                           0.6
snapshot / "x.y.git-<date>" package, version from a banner  0.5
"x.y.git-<date>" package, no banner (base release kept)     0.5
snapshot or unparseable version, no banner (no version)     0.3
==========================================================  ==========

A component with no known version keeps its CPE with version ``*`` (any), so a later CVE
match over-reports instead of silently missing it.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from packageurl import PackageURL

from firmsift.identify.catalog import Catalog, Entry, source_key
from firmsift.identify.versions import (
    ParsedVersion,
    parse_banner,
    parse_kernel,
    parse_kmod,
    parse_version,
)
from firmsift.schemas import (
    Component,
    CpeSource,
    IdentifyOutput,
    IdentityMethod,
    PackageRecord,
    RootfsEvidence,
    SignatureHit,
    VersionKind,
)

CONF_AGREE = 1.0
CONF_DB = 0.9
CONF_CONFLICT = 0.6
CONF_BANNER = 0.6
CONF_SNAPSHOT_BANNER = 0.5
CONF_BASE_SNAPSHOT = 0.5
CONF_NONE = 0.3

# How confident each kind of evidence is on its own (CycloneDX evidence.identity.methods).
METHOD_DB_RELEASE = 0.9
METHOD_DB_SNAPSHOT = 0.5
METHOD_BANNER = 0.8
METHOD_MODULE_DIR = 0.7
METHOD_OS_RELEASE = 0.9

_CPE_KEEP = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
MAX_FILES = 5000


# --- small helpers ---------------------------------------------------------------------


def cpe_escape(value: str) -> str:
    """Quote a value for a CPE 2.3 formatted string (``\\`` before special characters)."""
    return "".join(c if c in _CPE_KEEP else "\\" + c for c in value)


def cpe23(base: str, version: str | None) -> str:
    part, vendor, product = base.split(":")
    ver = cpe_escape(version) if version else "*"
    return f"cpe:2.3:{part}:{vendor}:{product}:{ver}:*:*:*:*:*:*:*"


def cpe22_base(cpe_id: str) -> str | None:
    """OpenWrt's ``CPE-ID: cpe:/a:thekelleys:dnsmasq`` -> ``a:thekelleys:dnsmasq``."""
    value = cpe_id.strip().lower()
    if not value.startswith("cpe:/"):
        return None
    parts = value[5:].split(":")
    if len(parts) < 3 or parts[0] not in ("a", "o", "h"):
        return None
    ok = all(p and all(c in _CPE_KEEP or c == "~" for c in p) for p in parts[1:3])
    return ":".join(parts[:3]) if ok else None


def purl_for(name: str, version: str | None, distro: str | None) -> str:
    qualifiers = {"distro": distro} if distro else None
    return PackageURL(type="generic", name=name, version=version, qualifiers=qualifiers).to_string()


@dataclass
class Banner:
    version: str
    technique: str  # "binary-analysis" or "filename"
    detail: str


@dataclass
class Assessment:
    version: str | None
    kind: VersionKind
    confidence: float
    conflict: list[str] = field(default_factory=list)


def assess(db: ParsedVersion | None, banners: list[Banner]) -> Assessment:  # noqa: PLR0911
    """Combine a package-DB version with banner versions into one claim (scale above)."""
    seen = Counter(b.version for b in banners)
    versions = sorted(seen)
    single = versions[0] if len(versions) == 1 else None
    db_kind = db.kind if db is not None else VersionKind.UNKNOWN

    if db is not None and db.upstream and db_kind in (VersionKind.RELEASE, VersionKind.DEVEL):
        if not versions:
            return Assessment(db.upstream, db_kind, CONF_DB)
        if versions == [db.upstream]:
            return Assessment(db.upstream, db_kind, CONF_AGREE)
        return Assessment(db.upstream, db_kind, CONF_CONFLICT, versions)
    if db is not None and db_kind is VersionKind.BASE_SNAPSHOT:
        if single is not None:
            return Assessment(single, VersionKind.BASE_SNAPSHOT, CONF_SNAPSHOT_BANNER)
        return Assessment(db.upstream, VersionKind.BASE_SNAPSHOT, CONF_BASE_SNAPSHOT, versions)
    if db is not None and db_kind is VersionKind.SNAPSHOT:
        if single is not None:
            kind = parse_banner(single).kind
            shown = VersionKind.DEVEL if kind is VersionKind.DEVEL else VersionKind.SNAPSHOT
            return Assessment(single, shown, CONF_SNAPSHOT_BANNER)
        return Assessment(None, VersionKind.SNAPSHOT, CONF_NONE, versions)
    # No package DB version we can use.
    if single is not None:
        return Assessment(single, parse_banner(single).kind, CONF_BANNER)
    if versions:
        top = seen.most_common(1)[0][0]
        return Assessment(top, parse_banner(top).kind, CONF_SNAPSHOT_BANNER, versions)
    return Assessment(None, db_kind if db is not None else VersionKind.UNKNOWN, CONF_NONE)


# --- per root filesystem ---------------------------------------------------------------


@dataclass
class _Context:
    rootfs: RootfsEvidence
    first: bool  # banners outside any rootfs (kernel images) count for the first one only
    signatures: list[SignatureHit]
    catalog: Catalog
    distro: str | None
    prefix: str
    kernel: str | None = None


def _banners(ctx: _Context, entry: Entry, files: set[str], scope: str) -> list[Banner]:
    """Version banners for ``entry``: from the component's own files when it has any."""
    out: list[Banner] = []
    for hit in ctx.signatures:
        if hit.component not in entry.signatures:
            continue
        for loc in hit.locations:
            here = loc.rootfs == ctx.rootfs.path
            outside = loc.rootfs is None and ctx.first and scope == "image"
            if not (here or outside):
                continue
            own = loc.rootfs_path in files if loc.rootfs_path is not None else False
            if here and files and scope == "component" and not own:
                continue
            where = loc.rootfs_path if here else loc.path
            out.append(Banner(hit.version, "binary-analysis", f"'{hit.example}' in {where}"))
            break  # one location per (signature, version) is enough evidence
    return out


def _scope(entry: Entry) -> str:
    if entry.version_rule == "kernel":
        return "image"
    if "gcc" in entry.signatures:
        return "rootfs"
    return "component"


def _pick(packages: list[PackageRecord], rule: str) -> PackageRecord:
    if rule == "kernel":
        named = [p for p in packages if p.name == "kernel"]
        if named:
            return named[0]
    counts = Counter(p.version for p in packages)
    top = counts.most_common(1)[0][0]
    return sorted((p for p in packages if p.version == top), key=lambda p: p.name)[0]


def _db_version(ctx: _Context, pkg: PackageRecord, rule: str) -> ParsedVersion:
    if rule == "kernel":
        return parse_kernel(pkg.version)
    if rule == "kmod" or pkg.name.startswith("kmod-"):
        return parse_kmod(pkg.version, ctx.kernel)
    return parse_version(pkg.version)


def _methods(
    pkg: PackageRecord | None, db: ParsedVersion | None, banners: list[Banner]
) -> list[IdentityMethod]:
    methods = []
    if pkg is not None and db is not None:
        good = db.kind in (VersionKind.RELEASE, VersionKind.DEVEL)
        methods.append(
            IdentityMethod(
                technique="manifest-analysis",
                confidence=METHOD_DB_RELEASE if good else METHOD_DB_SNAPSHOT,
                value=f"{pkg.manager} package {pkg.name} {pkg.version}",
            )
        )
    for b in banners:
        methods.append(
            IdentityMethod(
                technique="binary-analysis" if b.technique == "binary-analysis" else "filename",
                confidence=METHOD_BANNER if b.technique == "binary-analysis" else METHOD_MODULE_DIR,
                value=f"{b.version}: {b.detail}"[:300],
            )
        )
    return methods


def _cpe(
    entry: Entry | None, packages: list[PackageRecord]
) -> tuple[str | None, CpeSource, dict[str, str]]:
    control = sorted({b for p in packages if p.cpe_id and (b := cpe22_base(p.cpe_id))})
    props: dict[str, str] = {}
    if entry is not None and entry.cpe is not None:
        if entry.cpe in control or any(a in control for a in entry.cpe_aliases):
            return entry.cpe, CpeSource.CONTROL, props
        if control:
            props["firmsift:control-cpe"] = ", ".join(control)
        return entry.cpe, CpeSource.CATALOG, props
    if control:
        if len(control) > 1:
            props["firmsift:control-cpe"] = ", ".join(control)
        return control[0], CpeSource.CONTROL, props
    return None, CpeSource.NONE, props


def _type(entry: Entry | None, packages: list[PackageRecord]) -> Any:
    if entry is not None:
        return entry.type
    names = [p.name for p in packages]
    if names and all(n.startswith("kmod-") for n in names):
        return "device-driver"
    if names and all(n.startswith("lib") for n in names):
        return "library"
    return "application"


def _component(
    ctx: _Context,
    *,
    name: str,
    entry: Entry | None,
    packages: list[PackageRecord],
    banners: list[Banner],
    extra_files: Iterable[str] = (),
) -> Component:
    rule = entry.version_rule if entry is not None else "package"
    pkg = _pick(packages, rule) if packages else None
    db = _db_version(ctx, pkg, rule) if pkg is not None else None
    result = assess(db, banners)
    base, cpe_source, props = _cpe(entry, packages)

    props["firmsift:rootfs"] = ctx.rootfs.path
    if pkg is not None:
        props["firmsift:distro-version"] = pkg.version
        if pkg.license:
            props["firmsift:license"] = pkg.license
    if db is not None and db.snapshot_date:
        props["firmsift:snapshot-date"] = db.snapshot_date
    if db is not None and db.commit:
        props["firmsift:snapshot-commit"] = db.commit
    if result.conflict:
        props["firmsift:version-conflict"] = (
            f"banner {', '.join(result.conflict)} vs package {db.upstream if db else '?'}"
        )
    if entry is not None and entry.cpe_aliases:
        props["firmsift:cpe-aliases"] = ", ".join(entry.cpe_aliases)
    if entry is not None and entry.note:
        props["firmsift:note"] = entry.note
    if any(p.files_truncated for p in packages):
        props["firmsift:files-truncated"] = "true"

    files = sorted({f for p in packages for f in p.files} | set(extra_files))[:MAX_FILES]
    return Component(
        bom_ref="",  # assigned once all components exist
        name=name,
        version=result.version,
        version_kind=result.kind,
        type=_type(entry, packages),
        cpe=cpe23(base, result.version) if base else None,
        cpe_source=cpe_source,
        purl=purl_for(name, result.version, ctx.distro),
        confidence=result.confidence,
        methods=_methods(pkg, db, banners),
        packages=sorted(f"{p.name} {p.version}" for p in packages),
        files=files,
        properties=props,
    )


def _os_component(ctx: _Context) -> Component | None:
    osr = ctx.rootfs.os_release or {}
    owrt = ctx.rootfs.openwrt_release or {}
    is_openwrt = owrt.get("DISTRIB_ID", "").lower() == "openwrt"
    derivative = None
    if is_openwrt and osr.get("ID") and osr["ID"].lower() != "openwrt":
        # A product built on OpenWrt that rebrands os-release (vendor or training images):
        # the base system, and its CVEs, are OpenWrt at DISTRIB_RELEASE.
        derivative = " ".join(v for v in (osr.get("NAME") or osr["ID"], osr.get("VERSION")) if v)
        osr = {}
    os_id = osr.get("ID") or ("openwrt" if is_openwrt else None)
    if os_id is None:
        return None
    entry = ctx.catalog.os_entry(os_id)
    claims = [v for v in (osr.get("VERSION_ID"), owrt.get("DISTRIB_RELEASE")) if v]
    version = claims[0] if claims else None
    kind = VersionKind.RELEASE
    confidence = CONF_AGREE if len(claims) == 2 and len(set(claims)) == 1 else CONF_DB
    props = {"firmsift:rootfs": ctx.rootfs.path}
    if derivative:
        props["firmsift:derivative"] = derivative[:200]
    if len(set(claims)) > 1:
        confidence = CONF_CONFLICT
        props["firmsift:version-conflict"] = " vs ".join(claims)
    if version is not None and version.upper() == "SNAPSHOT":
        version, kind, confidence = None, VersionKind.SNAPSHOT, CONF_NONE
    if not claims:
        kind, confidence = VersionKind.UNKNOWN, CONF_NONE
    for key, value in (
        ("firmsift:build-id", osr.get("BUILD_ID") or owrt.get("DISTRIB_REVISION")),
        ("firmsift:board", osr.get("OPENWRT_BOARD") or owrt.get("DISTRIB_TARGET")),
        ("firmsift:arch", osr.get("OPENWRT_ARCH") or owrt.get("DISTRIB_ARCH")),
    ):
        if value:
            props[key] = value
    methods = [
        IdentityMethod(technique="manifest-analysis", confidence=METHOD_OS_RELEASE, value=v)
        for v in (
            f"os-release VERSION_ID={osr['VERSION_ID']}" if osr.get("VERSION_ID") else None,
            f"openwrt_release DISTRIB_RELEASE={owrt['DISTRIB_RELEASE']}"
            if owrt.get("DISTRIB_RELEASE")
            else None,
        )
        if v
    ]
    name = entry.name if entry else os_id
    return Component(
        bom_ref="",
        name=name,
        version=version,
        version_kind=kind,
        type="operating-system",
        cpe=cpe23(entry.cpe, version) if entry else None,
        cpe_source=CpeSource.CATALOG if entry else CpeSource.NONE,
        purl=None,
        confidence=confidence,
        methods=methods,
        packages=[],
        files=[],
        properties=props,
    )


def _kernel_version(ctx: _Context) -> str | None:
    for p in ctx.rootfs.packages:
        if p.name == "kernel":
            parsed = parse_kernel(p.version)
            if parsed.upstream:
                return parsed.upstream
    dirs = {parse_kernel(d).upstream for d in ctx.rootfs.module_dirs} - {None}
    return next(iter(dirs)) if len(dirs) == 1 else None


def _resolve_rootfs(ctx: _Context, interpreters: frozenset[str]) -> list[Component]:
    ctx.kernel = _kernel_version(ctx)
    components: list[Component] = []
    if (os_comp := _os_component(ctx)) is not None:
        components.append(os_comp)

    by_entry: dict[str, list[PackageRecord]] = {}
    unmapped: dict[str, list[PackageRecord]] = {}
    for pkg in ctx.rootfs.packages:
        entries = ctx.catalog.entries_for(pkg.name, pkg.source, interpreters)
        for entry in entries:
            by_entry.setdefault(entry.name, []).append(pkg)
        if not entries:
            unmapped.setdefault(source_key(pkg.name, pkg.source), []).append(pkg)

    done: set[str] = set()
    for entry in ctx.catalog.component:
        packages = by_entry.get(entry.name)
        if not packages:
            continue
        files = {f for p in packages for f in p.files}
        banners = _banners(ctx, entry, files, _scope(entry))
        if entry.version_rule == "kernel":
            banners += [
                Banner(v, "filename", f"lib/modules/{d}")
                for d in ctx.rootfs.module_dirs
                if (v := parse_kernel(d).upstream)
            ]
        components.append(
            _component(ctx, name=entry.name, entry=entry, packages=packages, banners=banners)
        )
        done.add(entry.name)

    for key in sorted(unmapped):
        components.append(_component(ctx, name=key, entry=None, packages=unmapped[key], banners=[]))

    # Banner-only components (firmware without a package DB, or software outside it).
    for entry in ctx.catalog.component:
        if entry.name in done or not entry.banner_only or not entry.signatures:
            continue
        banners = _banners(ctx, entry, set(), _scope(entry))
        if entry.version_rule == "kernel" and not ctx.rootfs.packages:
            banners += [
                Banner(v, "filename", f"lib/modules/{d}")
                for d in ctx.rootfs.module_dirs
                if (v := parse_kernel(d).upstream)
            ]
        if not banners:
            continue
        where = [
            loc.rootfs_path
            for hit in ctx.signatures
            if hit.component in entry.signatures
            for loc in hit.locations
            if loc.rootfs == ctx.rootfs.path and loc.rootfs_path is not None
        ]
        components.append(
            _component(
                ctx, name=entry.name, entry=entry, packages=[], banners=banners, extra_files=where
            )
        )
    return components


@dataclass
class Resolution:
    components: list[Component]
    summary: dict[str, Any]


def _assign_refs(components: list[Component], prefix: str, used: set[str]) -> None:
    for comp in components:
        base = f"{prefix}{comp.name}@{comp.version or 'unknown'}"
        ref, n = base, 1
        while ref in used:
            n += 1
            ref = f"{base}#{n}"
        used.add(ref)
        comp.bom_ref = ref


def resolve(evidence: IdentifyOutput, interpreters: Iterable[str], catalog: Catalog) -> Resolution:
    interp = frozenset(i for i in interpreters if i)
    components: list[Component] = []
    used: set[str] = set()
    gaps: list[str] = []
    multi = len(evidence.rootfs) > 1
    for i, rootfs in enumerate(evidence.rootfs):
        osr = rootfs.os_release or {}
        distro = None
        if osr.get("ID") and osr.get("VERSION_ID"):
            distro = f"{osr['ID']}-{osr['VERSION_ID']}"
        ctx = _Context(
            rootfs=rootfs,
            first=i == 0,
            signatures=evidence.signatures,
            catalog=catalog,
            distro=distro,
            prefix=f"rootfs{i}/" if multi else "",
        )
        found = _resolve_rootfs(ctx, interp)
        _assign_refs(found, ctx.prefix, used)
        components.extend(found)
        if rootfs.package_manager is None:
            gaps.append(f"{rootfs.path}: no supported package database; banners only")
        gaps.extend(f"{rootfs.path}: {note}" for note in rootfs.notes)
    if evidence.scanned.truncated:
        gaps.append("signature scan stopped at its file or byte limit")
    if evidence.scanned.skipped_large:
        gaps.append(f"{evidence.scanned.skipped_large} file(s) too large for the signature scan")
    return Resolution(components, summarise(components, gaps))


def summarise(components: list[Component], gaps: list[str]) -> dict[str, Any]:
    bands = {"high": 0, "medium": 0, "low": 0}
    for c in components:
        bands["high" if c.confidence >= 0.9 else "medium" if c.confidence >= 0.5 else "low"] += 1
    return {
        "components": len(components),
        "confidence": bands,
        "with_cpe": sum(1 for c in components if c.cpe),
        "unmapped": sum(1 for c in components if not c.cpe),
        "cpe_source": dict(sorted(Counter(c.cpe_source.value for c in components).items())),
        "version_conflicts": sum(
            1 for c in components if "firmsift:version-conflict" in c.properties
        ),
        "cpe_disagreements": sum(1 for c in components if "firmsift:control-cpe" in c.properties),
        "no_version": sum(1 for c in components if c.version is None),
        "coverage_gaps": gaps,
    }
