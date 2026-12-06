"""Measure the Phase 4 binary analysis on a finished job (ADR 0007, docs/binary-analysis.md).

Runs the analysis **without the cache** (so the time and memory are real), stores the
results like the worker does, and writes a JSON report with, per ELF file: functions, how
many are named, call sites (direct, GOT-resolved, unresolved), address-taken functions,
reachability, seeds, and the independent import check (Ghidra's externals against the
dynamic symbols FirmSift's own reader found). Every number in docs/binary-analysis.md comes
from a report this script wrote.

    uv run python eval/binary_measure.py <job id | image path | corpus name> --label NAME
        [--mode matched|all] [--out eval/reports/binary-NAME.json]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from firmsift.binary import stage
from firmsift.binary.callgraph import reachable
from firmsift.config import Settings
from firmsift.schemas import BinaryAnalysis, FileKind
from firmsift.store import binaries, jobs
from firmsift.store.db import connect, migrate
from firmsift.unpack.sandbox import Mount
from firmsift.unpack.unblob import OUT, job_labels, volume_name


def row(path: str, kind: str, components: list[str], a: BinaryAnalysis) -> dict[str, Any]:
    s = a.stats
    out: dict[str, Any] = {
        "path": path,
        "kind": kind,
        "components": components,
        "status": a.status,
        "sha256": a.sha256,
        "imports": len(a.imports),
        "exports": len(a.exports),
        "limits": a.limits,
    }
    if a.kind == "kernel_module" or not s:
        return out | {"functions": s.get("functions", 0)}
    calls = s["call_sites_direct"] + s["call_sites_computed_resolved"] + s["call_sites_unresolved"]
    reach = reachable(a)
    return out | {
        "functions": s["functions"],
        "named": s["named"],
        "thunks": s["thunks"],
        "roots": s["roots"],
        "address_taken": s["address_taken"],
        "edges": s["edges"],
        "call_sites": calls,
        "call_sites_direct": s["call_sites_direct"],
        "call_sites_got_resolved": s["call_sites_computed_resolved"],
        "call_sites_unresolved": s["call_sites_unresolved"],
        "resolved_share": round(1 - s["call_sites_unresolved"] / calls, 4) if calls else None,
        "seeds": s["seeds"],
        "mips16_file": a.elf is not None and a.elf.mips16,
        "mips16_functions": s.get("mips16_functions", 0),
        "seeds_without_function": s["seeds_without_function"],
        "imports_match_ghidra": not any("imports differ" in x for x in a.limits),
        "reachable": len(reach.reachable),
        "unreachable": len(reach.unreachable),
        "reachable_only_via_indirect": len(reach.via_indirect),
        "seconds_share": a.seconds,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("job", help="job id, image path, or corpus image name")
    parser.add_argument("--label", required=True, help="report name, e.g. openwrt-19.07.10")
    parser.add_argument("--mode", choices=["matched", "all"], default="matched")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    settings = Settings()
    out_path = args.out or Path("eval/reports") / f"binary-{args.label}.json"

    from firmsift.__main__ import _find_job  # noqa: PLC0415 - reuse the CLI's job lookup

    with connect(settings.database_url) as conn:
        migrate(conn)
        job = _find_job(conn, args.job)
        if job is None:
            print(f"{args.job}: no such job", file=sys.stderr)
            return 1
        targets = stage.select_targets(
            jobs.all_files(conn, job.id),
            jobs.list_components(conn, job.id, limit=1_000_000).items,
            jobs.all_cves(conn, job.id),
            args.mode,
        )
        analyzers = stage.analyzer_ids(settings)
        outcome = stage.analyze_uncached(
            Mount("volume", volume_name(job.id), OUT, readonly=True),
            f"{OUT}/extract",
            targets,
            settings,
            analyzers,
            job_labels(job.id),
            f"measure-{str(job.id)[:8]}",
        )
        for a in outcome.analyses:
            binaries.put(conn, a)

    by_sha = {a.sha256: a for a in outcome.analyses}
    rows = [
        row(t.path.split("_extract/", 1)[-1], t.kind, list(t.components), by_sha[t.sha256])
        for t in targets
    ]
    userland = [r for r in rows if r["kind"] != FileKind.KERNEL_MODULE and "call_sites" in r]
    calls = sum(r["call_sites"] for r in userland)
    unresolved = sum(r["call_sites_unresolved"] for r in userland)
    report = {
        "job": str(job.id),
        "image_sha256": job.sha256,
        "label": args.label,
        "mode": args.mode,
        "analyzers": {"userland": analyzers.userland, "kernel_module": analyzers.kernel_module},
        "ghidra_image": settings.ghidra_image,
        "ghidra_heap": settings.ghidra_heap,
        "container_memory_limit": settings.ghidra_memory,
        "run": outcome.summary,
        "totals": {
            "files": len(rows),
            "userland": len(userland),
            "kernel_modules": sum(r["kind"] == FileKind.KERNEL_MODULE for r in rows),
            "status": {s: sum(r["status"] == s for r in rows) for s in {r["status"] for r in rows}},
            "functions": sum(r["functions"] for r in userland),
            "named": sum(r["named"] for r in userland),
            "call_sites": calls,
            "call_sites_unresolved": unresolved,
            "resolved_share": round(1 - unresolved / calls, 4) if calls else None,
            "imports_match_ghidra": sum(r["imports_match_ghidra"] for r in userland),
            "seeds_without_function": sum(r["seeds_without_function"] for r in userland),
        },
        "files": rows,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, sort_keys=True, default=str) + "\n")
    print(json.dumps(report["run"], sort_keys=True))
    print(json.dumps(report["totals"], sort_keys=True))
    for r in userland:
        print(
            f"  {r['path']:<34} fn {r['functions']:>5} named {r['named']:>5}"
            f" calls {r['call_sites']:>6} unres {r['call_sites_unresolved']:>4}"
            f" taken {r['address_taken']:>4} unreach {r['unreachable']:>5}"
            f" imports_ok {r['imports_match_ghidra']}"
        )
    print(f"wrote {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
