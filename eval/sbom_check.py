"""Score a CycloneDX SBOM against a hand-checked component list.

    uv run python eval/sbom_check.py <sbom.cdx.json> [--truth eval/groundtruth/<file>.csv]

For each truth row (component, version, CPE part:vendor:product) the SBOM is searched for
a CPE with the same part:vendor:product. A component counts as **correct** only if one of
those CPEs also carries the right version. Every CPE a tool emits is considered (the
``cpe`` field and Syft's extra ``syft:cpe23`` properties), so a tool is not penalised for
where it puts them. Results: ``correct`` / ``wrong version`` / ``missing``.

The SBOM is data from another tool or from firmware; it is parsed as JSON only.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_TRUTH = (
    Path(__file__).resolve().parent / "groundtruth" / "sbom-openwrt-19.07.10-archer-c7-v2.csv"
)


@dataclass(frozen=True)
class Truth:
    component: str
    version: str
    cpe: str  # part:vendor:product


def load_truth(path: Path) -> list[Truth]:
    with path.open(newline="", encoding="utf-8") as fh:
        return [Truth(r["component"], r["version"], r["cpe"]) for r in csv.DictReader(fh)]


def cpe_parts(cpe: str) -> tuple[str, str] | None:
    """``cpe:2.3:a:busybox:busybox:1.30.1:*...`` -> ``("a:busybox:busybox", "1.30.1")``."""
    parts = cpe.split(":")
    if len(parts) < 6 or parts[:2] != ["cpe", "2.3"]:
        return None
    return ":".join(parts[2:5]).lower(), parts[5].replace("\\", "")


def all_cpes(component: dict[str, Any]) -> list[str]:
    found = [component["cpe"]] if isinstance(component.get("cpe"), str) else []
    for prop in component.get("properties") or []:
        if prop.get("name") == "syft:cpe23" and isinstance(prop.get("value"), str):
            found.append(prop["value"])
    return found


def walk_components(nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for node in nodes:
        out.append(node)
        out.extend(walk_components(node.get("components") or []))
    return out


def score(sbom: dict[str, Any], truth: list[Truth]) -> list[tuple[Truth, str, str]]:
    seen: dict[str, set[str]] = {}
    components = walk_components(sbom.get("components") or [])
    meta = (sbom.get("metadata") or {}).get("component")
    if isinstance(meta, dict):
        components.append(meta)
    for comp in components:
        for cpe in all_cpes(comp):
            if parsed := cpe_parts(cpe):
                seen.setdefault(parsed[0], set()).add(parsed[1])
    rows = []
    for t in truth:
        versions = seen.get(t.cpe.lower(), set())
        if t.version in versions:
            rows.append((t, "correct", t.version))
        elif versions:
            rows.append((t, "wrong version", ", ".join(sorted(versions))[:60]))
        else:
            rows.append((t, "missing", "-"))
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("sbom", type=Path)
    parser.add_argument("--truth", type=Path, default=DEFAULT_TRUTH)
    args = parser.parse_args(argv)
    sbom = json.loads(args.sbom.read_text(encoding="utf-8"))
    truth = load_truth(args.truth)
    rows = score(sbom, truth)
    print(f"SBOM:  {args.sbom}")
    print(f"truth: {args.truth} ({len(truth)} components)\n")
    print(
        f"{'component':<16} {'expected':<10} {'CPE (part:vendor:product)':<38} {'result':<14} found"
    )
    for t, result, found in rows:
        print(f"{t.component:<16} {t.version:<10} {t.cpe:<38} {result:<14} {found}")
    correct = sum(1 for _, r, _ in rows if r == "correct")
    print(f"\ncorrect: {correct}/{len(rows)}")
    return 0 if correct == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())
