"""Measure the Phase 5 reachability filter on a finished job (ADR 0008, docs/reachability.md).

Re-runs the filter on the job's kept volume (verdicts are stored, as ``firmsift filter``
does), then writes a JSON report and the filtered CSV: pairs per verdict, tier, confidence,
fix-data source and component; the share of version-matched pairs downgraded, overall and
by severity; the kernel export check (the reconstructed build against the names the shipped
kernel exports); and a fixed sample of verdicts per (component, verdict) for hand-checking.
Every number in docs/reachability.md comes from a report this script wrote. No recall is
claimed here: that needs fixed-later truth (Phase 6).

    uv run python eval/filter_measure.py <job id | image path | corpus name> --label NAME
        [--out eval/reports/filter-NAME.json] [--sample 3]
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from firmsift.config import Settings
from firmsift.reachability.stage import (
    EVIDENCE,
    FILTERED_FIELDS,
    filtered_rows,
    headline,
)
from firmsift.schemas import Verdict
from firmsift.store import jobs
from firmsift.store.db import connect, migrate
from firmsift.unpack.worker import refilter


def _pick(verdicts: list[Verdict], n: int) -> list[Verdict]:
    """A fixed, spread-out sample: order by a hash of the CVE id, take the first ``n``."""
    return sorted(verdicts, key=lambda v: hashlib.sha256(v.cve_id.encode()).hexdigest())[:n]


def main(argv: list[str] | None = None) -> int:  # noqa: PLR0915 - one report
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("job", help="job id, image path, or corpus image name")
    parser.add_argument("--label", required=True, help="report name, e.g. openwrt-19.07.10")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--sample", type=int, default=3, help="verdicts per (component, verdict)")
    args = parser.parse_args(argv)
    settings = Settings()
    out_path = args.out or Path("eval/reports") / f"filter-{args.label}.json"

    from firmsift.__main__ import _find_job  # noqa: PLC0415 - reuse the CLI's job lookup

    with connect(settings.database_url) as conn:
        migrate(conn)
        job = _find_job(conn, args.job)
        if job is None:
            print(f"{args.job}: no such job", file=sys.stderr)
            return 1
        filtering = refilter(conn, job, settings)
        matches = jobs.all_cves(conn, job.id)

    verdicts = filtering.verdicts
    summary = filtering.summary
    severity: dict[tuple[str, str], int] = Counter()
    by_pair = {(v.bom_ref, v.cve_id): v for v in verdicts}
    seen: set[tuple[str, str]] = set()
    for m in matches:
        key = (m.bom_ref, m.cve_id)
        if m.match_kind not in EVIDENCE or key in seen or key not in by_pair:
            continue
        seen.add(key)
        kept = "downgraded" if by_pair[key].downgraded else "kept"
        severity[(m.severity or "NONE", kept)] += 1
    by_severity: dict[str, dict[str, int]] = defaultdict(dict)
    for (sev, kept), n in sorted(severity.items()):
        by_severity[sev][kept] = n

    # A kernel CVE often matches both linux and linux-backports (one CPE): per CVE, it is
    # downgraded only when every one of its pairs is.
    per_cve: dict[str, list[Verdict]] = defaultdict(list)
    for v in verdicts:
        per_cve[v.cve_id].append(v)
    cve_down = sum(all(v.downgraded for v in vs) for vs in per_cve.values())
    unique_cves = {
        "cves": len(per_cve),
        "downgraded": cve_down,
        "kept": len(per_cve) - cve_down,
        "downgraded_share": round(cve_down / len(per_cve), 4) if per_cve else None,
    }

    groups: dict[tuple[str, str], list[Verdict]] = defaultdict(list)
    for v in verdicts:
        groups[(v.component, v.verdict)].append(v)
    samples = [
        {
            "component": v.component,
            "cve": v.cve_id,
            "verdict": v.verdict,
            "tier": v.tier,
            "confidence": v.confidence,
            "fix_source": v.fix_source,
            "why": headline(v),
        }
        for key in sorted(groups)
        for v in _pick(groups[key], args.sample)
    ]
    report: dict[str, Any] = {
        "job": str(job.id),
        "image_sha256": job.sha256,
        "label": args.label,
        "summary": {k: v for k, v in summary.items() if k != "kernel_validation"},
        "kernel_validation": summary.get("kernel_validation"),
        "unique_cves": unique_cves,
        "version_matched_by_severity": by_severity,
        "samples": samples,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, sort_keys=True, default=str) + "\n")
    csv_path = out_path.with_suffix(".csv")
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=FILTERED_FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(filtered_rows(matches, verdicts))

    keys = ("pairs", "downgraded", "kept", "downgraded_share", "verdicts", "tiers", "confidence")
    print(json.dumps({k: summary.get(k) for k in keys}, sort_keys=True))
    print("fix data:", json.dumps(summary.get("fix_source"), sort_keys=True))
    for name, counts in summary.get("components", {}).items():
        print(f"  {name:<18} {json.dumps(counts, sort_keys=True)}")
    print("unique CVEs:", json.dumps(unique_cves, sort_keys=True))
    print("by severity:", json.dumps(by_severity, sort_keys=True))
    validation = summary.get("kernel_validation") or {}
    check = {k: validation.get(k) for k in ("counts", "agreement")}
    print("kernel export check:", json.dumps(check))
    for line in summary.get("limits", []):
        print(f"limit: {line}")
    print(f"wrote {out_path} and {csv_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
