"""Recall, false-positive reduction and findings per image (ADR 0009). Pure functions.

The unit is the **unique CVE per image**: a kernel CVE that matches both ``linux`` and
``linux-backports`` counts once.

- ``positives``: CVEs whose code shipped, that this version has, and that a later release
  fixed (truth label ``positive``).
- ``negatives``: CVEs whose code did not ship, or that the CNA says this version doesn't
  have (truth label ``negative``). These are the false positives of plain SBOM matching.
- ``shipped``: positives plus shipped CVEs with no later fix in the corpus.

For one baseline's kept set ``K``:

- recall = |positives ∩ K| / |positives|;
- shipped recall = |shipped ∩ K| / |shipped|;
- FPs removed = |negatives \\ K| / |negatives|;
- precision = |shipped ∩ K| / |(shipped + negatives) ∩ K|;
- reduction = 1 - |K ∩ U| / |U|, where U is baseline 2's universe. Findings (|K|) may
  include CVEs outside U for Grype; those have no truth label and are counted apart.
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any


def wilson(k: int, n: int, z: float = 1.959964) -> tuple[float, float] | None:
    """The Wilson score interval for k successes in n trials (95% by default)."""
    if n <= 0:
        return None
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


def ratio(k: int, n: int) -> float | None:
    return round(k / n, 4) if n else None


@dataclass(frozen=True)
class Sets:
    universe: frozenset[str]  # baseline 2: every version-matched CVE
    positives: frozenset[str]
    negatives: frozenset[str]
    shipped: frozenset[str]
    userland: frozenset[str]  # CVEs with no kernel pair


def sets_from_labels(labels: Mapping[str, str], userland: Iterable[str]) -> Sets:
    universe = frozenset(labels)
    pos = frozenset(c for c, lab in labels.items() if lab == "positive")
    neg = frozenset(c for c, lab in labels.items() if lab == "negative")
    shipped = pos | frozenset(c for c, lab in labels.items() if lab == "shipped_other")
    return Sets(universe, pos, neg, shipped, frozenset(userland) & universe)


def score(kept: Iterable[str], s: Sets) -> dict[str, Any]:
    k = frozenset(kept)
    in_u = k & s.universe
    tp = len(s.positives & k)
    sh = len(s.shipped & k)
    removed = len(s.negatives - k)
    judged = len((s.shipped | s.negatives) & k)
    ci = wilson(tp, len(s.positives))
    u_land = s.userland
    return {
        "findings": len(k),
        "findings_in_universe": len(in_u),
        "findings_outside_universe": len(k - s.universe),
        "reduction": ratio(len(s.universe) - len(in_u), len(s.universe)),
        "recall": {
            "kept": tp,
            "of": len(s.positives),
            "share": ratio(tp, len(s.positives)),
            "wilson95": [round(ci[0], 4), round(ci[1], 4)] if ci else None,
        },
        "shipped_recall": {"kept": sh, "of": len(s.shipped), "share": ratio(sh, len(s.shipped))},
        "fp_removed": {
            "removed": removed,
            "of": len(s.negatives),
            "share": ratio(removed, len(s.negatives)),
        },
        "precision": {"shipped": sh, "of": judged, "share": ratio(sh, judged)},
        "userland_reduction": ratio(len(u_land) - len(u_land & k), len(u_land)),
        "misses": sorted(s.positives - k),
        "shipped_dropped": sorted(s.shipped - k),
    }


def add_scores(items: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Corpus totals: sum the counts of per-image scores (micro average)."""
    rows = list(items)

    def total(*path: str) -> int:
        out = 0
        for r in rows:
            v: Any = r
            for p in path:
                v = v[p]
            out += int(v)
        return out

    tp, pos = total("recall", "kept"), total("recall", "of")
    sh, shipped = total("shipped_recall", "kept"), total("shipped_recall", "of")
    rem, neg = total("fp_removed", "removed"), total("fp_removed", "of")
    jk, judged = total("precision", "shipped"), total("precision", "of")
    universe = sum(int(r["findings_in_universe"]) for r in rows)
    ci = wilson(tp, pos)
    return {
        "findings": total("findings"),
        "findings_in_universe": universe,
        "findings_outside_universe": total("findings_outside_universe"),
        "recall": {
            "kept": tp,
            "of": pos,
            "share": ratio(tp, pos),
            "wilson95": [round(ci[0], 4), round(ci[1], 4)] if ci else None,
        },
        "shipped_recall": {"kept": sh, "of": shipped, "share": ratio(sh, shipped)},
        "fp_removed": {"removed": rem, "of": neg, "share": ratio(rem, neg)},
        "precision": {"shipped": jk, "of": judged, "share": ratio(jk, judged)},
        "misses": sum(len(r["misses"]) for r in rows),
    }


def confusion(verdicts: Mapping[str, str], labels: Mapping[str, str]) -> dict[str, dict[str, int]]:
    """Per filter verdict (of the CVE), how its CVEs are labelled by truth."""
    out: dict[str, dict[str, int]] = {}
    for cve, verdict in verdicts.items():
        lab = labels.get(cve, "unlabelled")
        out.setdefault(verdict, {}).setdefault(lab, 0)
        out[verdict][lab] += 1
    return {k: dict(sorted(v.items())) for k, v in sorted(out.items())}
