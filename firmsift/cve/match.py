"""Match identified components to CVEs using NVD's own applicability data (ADR 0006).

Pure functions on the host: the inputs are components from Postgres and an NVD snapshot,
never firmware bytes.

NVD describes where a CVE applies as *configurations*. Each is a list of nodes joined by
``AND``/``OR``, and each node is a list of CPE matches joined by ``OR``/``AND``. A CPE match
names a product and either one version or a version range. FirmSift evaluates them as
follows:

- a ``vulnerable: true`` match is satisfied when some component in this SBOM has the same
  part:vendor:product and a version inside the match (see :func:`check_version`);
- a ``vulnerable: false`` match names the platform the product runs on ("running on
  hardware X"). The SBOM does not list hardware, so it is **assumed** satisfied and the
  match says so (``platform_assumed``);
- a ``negate`` node is assumed satisfied the same way;
- a CVE matches a component when any configuration is satisfied with that component as one
  of the vulnerable products.

Every match carries a ``match_kind`` saying how strong the version evidence is. Only
``exact`` and ``in_range`` are real version matches; the others need review.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from firmsift.cve.feeds import split_cpe
from firmsift.cve.store import CveRecord, Snapshot
from firmsift.cve.version import compare
from firmsift.schemas import Component, CveMatch, MatchKind

ANY = "*"
NA = "-"
# Strongest first: when several CPE matches hit one component, the strongest is reported.
STRENGTH = [
    MatchKind.EXACT,
    MatchKind.IN_RANGE,
    MatchKind.ALL_VERSIONS,
    MatchKind.UNDETERMINED,
    MatchKind.VERSION_UNKNOWN,
]
VERSION_MATCHED = (MatchKind.EXACT, MatchKind.IN_RANGE)
_UNESCAPE = re.compile(r"\\(.)")


@dataclass(frozen=True)
class Cpe:
    part: str
    vendor: str
    product: str
    version: str  # unescaped
    update: str  # unescaped

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.part, self.vendor, self.product)


def parse_cpe(cpe: str) -> Cpe | None:
    f = split_cpe(cpe)
    if len(f) != 13 or f[0] != "cpe" or f[1] != "2.3":
        return None
    return Cpe(
        part=f[2].lower(),
        vendor=f[3].lower(),
        product=f[4].lower(),
        version=_UNESCAPE.sub(r"\1", f[5]),
        update=_UNESCAPE.sub(r"\1", f[6]),
    )


@dataclass(frozen=True)
class Target:
    """A component that can be matched: it has a parseable CPE."""

    bom_ref: str
    name: str
    version: str | None  # None when unknown (CPE version '*' or '-')
    cpe: Cpe


def targets(components: Iterable[Component]) -> list[Target]:
    out = []
    for c in components:
        cpe = parse_cpe(c.cpe) if c.cpe else None
        if cpe is None:
            continue
        version = None if cpe.version in (ANY, NA, "") else cpe.version
        out.append(Target(c.bom_ref, c.name, version, cpe))
    return sorted(out, key=lambda t: t.bom_ref)


def version_range(match: dict[str, Any]) -> str:
    """NVD's bounds as text, e.g. ``>=2.0 <2.83``; empty when there are none."""
    parts = []
    for key, op in (
        ("versionStartIncluding", ">="),
        ("versionStartExcluding", ">"),
        ("versionEndIncluding", "<="),
        ("versionEndExcluding", "<"),
    ):
        if key in match:
            parts.append(f"{op}{match[key]}")
    return " ".join(parts)


_BOUNDS = {
    "versionStartIncluding": lambda order: order >= 0,
    "versionStartExcluding": lambda order: order > 0,
    "versionEndIncluding": lambda order: order <= 0,
    "versionEndExcluding": lambda order: order < 0,
}


def _check_range(version: str, match: dict[str, Any]) -> MatchKind | None:
    """Criteria version ``*``: inside NVD's bounds, or every version when there are none."""
    bounds = [(key, str(match[key])) for key in _BOUNDS if key in match]
    if not bounds:
        return MatchKind.ALL_VERSIONS
    for key, bound in bounds:
        order = compare(version, bound)
        if order is None:
            return MatchKind.UNDETERMINED
        if not _BOUNDS[key](order):
            return None
    return MatchKind.IN_RANGE


def check_version(version: str | None, criteria: Cpe, match: dict[str, Any]) -> MatchKind | None:
    """How ``version`` relates to one CPE match: a kind, or None for "not affected"."""
    if version is None:
        return MatchKind.VERSION_UNKNOWN
    if criteria.version == NA:
        return MatchKind.UNDETERMINED
    if criteria.version == ANY:
        kind = _check_range(version, match)
    else:
        order = compare(version, criteria.version)
        if order is None:
            kind = MatchKind.EXACT if version == criteria.version else MatchKind.UNDETERMINED
        else:
            kind = MatchKind.EXACT if order == 0 else None
    # A concrete update ("rc1", "sp2") is something the SBOM can't confirm.
    if kind in (*VERSION_MATCHED, MatchKind.ALL_VERSIONS) and criteria.update not in (ANY, NA):
        return MatchKind.UNDETERMINED
    return kind


@dataclass(frozen=True)
class Hit:
    bom_ref: str
    kind: MatchKind
    criteria: str
    version_range: str


@dataclass(frozen=True)
class _Outcome:
    hits: tuple[Hit, ...]
    assumed: bool


def _combine(results: Sequence[_Outcome | None], operator: str) -> _Outcome | None:
    if operator == "AND":
        if any(r is None for r in results):
            return None
        present = [r for r in results if r is not None]
    else:
        present = [r for r in results if r is not None]
        if not present:
            return None
    return _Outcome(
        hits=tuple(h for r in present for h in r.hits),
        assumed=any(r.assumed for r in present),
    )


def _cpe_match(
    match: dict[str, Any], by_key: dict[tuple[str, str, str], list[Target]]
) -> _Outcome | None:
    if not match.get("vulnerable"):
        return _Outcome((), assumed=True)  # the platform: not in the SBOM, assumed present
    criteria = parse_cpe(str(match.get("criteria", "")))
    if criteria is None:
        return None
    hits = []
    for target in by_key.get(criteria.key, []):
        kind = check_version(target.version, criteria, match)
        if kind is not None:
            hits.append(Hit(target.bom_ref, kind, str(match["criteria"]), version_range(match)))
    return _Outcome(tuple(hits), assumed=False) if hits else None


def _node(
    node: dict[str, Any], by_key: dict[tuple[str, str, str], list[Target]]
) -> _Outcome | None:
    if node.get("negate"):
        return _Outcome((), assumed=True)
    results = [_cpe_match(m, by_key) for m in node.get("cpeMatch", [])]
    return _combine(results, str(node.get("operator", "OR")).upper())


def evaluate(
    configurations: list[dict[str, Any]], by_key: dict[tuple[str, str, str], list[Target]]
) -> dict[str, tuple[Hit, bool]]:
    """bom_ref -> (strongest hit, platform assumed) over all satisfied configurations."""
    best: dict[str, tuple[Hit, bool]] = {}
    for config in configurations:
        if config.get("negate"):
            continue  # never seen in NVD data; not guessed at
        nodes = [_node(n, by_key) for n in config.get("nodes", [])]
        outcome = _combine(nodes, str(config.get("operator", "OR")).upper())
        if outcome is None:
            continue
        for hit in outcome.hits:
            current = best.get(hit.bom_ref)
            if current is None or _stronger(hit, current[0]):
                best[hit.bom_ref] = (hit, outcome.assumed)
    return best


def _stronger(a: Hit, b: Hit) -> bool:
    ka, kb = STRENGTH.index(a.kind), STRENGTH.index(b.kind)
    return ka < kb or (ka == kb and (a.criteria, a.version_range) < (b.criteria, b.version_range))


def match_components(components: Iterable[Component], snapshot: Snapshot) -> list[CveMatch]:
    """Every (component, CVE) pair the snapshot's configurations support, sorted."""
    items = targets(components)
    by_key: dict[tuple[str, str, str], list[Target]] = defaultdict(list)
    for t in items:
        by_key[t.cpe.key].append(t)
    names = {t.bom_ref: t for t in items}
    candidate_ids = sorted({cve for key in by_key for cve in snapshot.candidates(*key)})
    matches = []
    for record in snapshot.cves(candidate_ids):
        for bom_ref, (hit, assumed) in sorted(evaluate(record.configurations, by_key).items()):
            matches.append(_to_match(names[bom_ref], hit, assumed, record, snapshot.info.id))
    return sorted(matches, key=lambda m: (m.bom_ref, m.cve_id))


def _to_match(target: Target, hit: Hit, assumed: bool, record: CveRecord, snap: str) -> CveMatch:
    return CveMatch(
        bom_ref=target.bom_ref,
        component=target.name,
        version=target.version,
        cve_id=record.id,
        match_kind=hit.kind,
        criteria=hit.criteria,
        version_range=hit.version_range,
        platform_assumed=assumed,
        cvss_score=record.cvss_score,
        severity=record.cvss_severity,
        cvss_version=record.cvss_version,
        published=record.published,
        snapshot_id=snap,
    )


def summarise(matches: Sequence[CveMatch], snapshot: Snapshot, targets_n: int) -> dict[str, Any]:
    by_kind = Counter(m.match_kind.value for m in matches)
    matched = [m for m in matches if m.match_kind in VERSION_MATCHED]
    severity = Counter((m.severity or "NONE") for m in matched)
    per_component: dict[str, dict[str, int]] = defaultdict(dict)
    for m in matches:
        bucket = per_component[m.component]
        bucket[m.match_kind.value] = bucket.get(m.match_kind.value, 0) + 1
    return {
        "status": "matched",
        "snapshot": snapshot.info.id,
        "snapshot_created": snapshot.info.created,
        "components_matched": targets_n,
        "pairs": len(matches),
        "cves": len({m.cve_id for m in matches}),
        "version_matched_pairs": len(matched),
        "version_matched_cves": len({m.cve_id for m in matched}),
        "by_kind": dict(sorted(by_kind.items())),
        "version_matched_by_severity": dict(sorted(severity.items())),
        "platform_assumed": sum(1 for m in matches if m.platform_assumed),
        "per_component": {k: dict(sorted(v.items())) for k, v in sorted(per_component.items())},
        "nvd_no_configurations": snapshot.info.counts.get("no_configurations", 0),
    }
