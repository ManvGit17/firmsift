"""Demo helper (ADR 0012, ADR 0013): resolve the stored corpus jobs and print the console links.

Reuses the already-ingested jobs (``make eval-data`` makes them) — no pipeline run, no Ghidra,
deterministic and inside the 6 GB budget. It prints the console URL and a ready diff link between
the oldest and newest OpenWrt releases that have a succeeded job, then the ``make demo`` recipe
starts the API so the printed ``/ui`` link works.

    uv run python eval/demo.py [--host 127.0.0.1] [--port 8000]
"""

from __future__ import annotations

import argparse
import sys

from firmsift.config import Settings
from firmsift.corpus import DEFAULT_CORPUS, load_corpus
from firmsift.evaluation.chain import ChainError, entries
from firmsift.schemas import Job
from firmsift.store import jobs
from firmsift.store.db import connect, migrate


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args(argv)
    base_url = f"http://{args.host}:{args.port}"

    settings = Settings()
    try:
        corpus = load_corpus(DEFAULT_CORPUS)
        chain = entries(corpus)
    except ChainError as exc:
        print(f"corpus is not a clean chain: {exc}", file=sys.stderr)
        return 1

    with connect(settings.database_url) as conn:
        migrate(conn)
        resolved: list[tuple[str, str | None, Job]] = []
        for e in chain:
            job = jobs.latest_succeeded(conn, e.image.sha256)
            if job is not None:
                resolved.append((e.label, e.release, job))

    if not resolved:
        print("no succeeded jobs found — run `make eval-data` first", file=sys.stderr)
        return 1

    print("Stored images (open the console and click one):")
    for label, release, job in resolved:
        tag = f"OpenWrt {release}" if release else "planted"
        print(f"  {label:<34} {tag:<14} job {job.id}")

    openwrt = [(rel, job) for _, rel, job in resolved if rel is not None]
    print()
    print(f"Console:  {base_url}/ui/")
    print(f"API docs: {base_url}/docs")
    if len(openwrt) >= 2:
        base_job, target_job = openwrt[0][1], openwrt[-1][1]
        print()
        print(f"Release diff {openwrt[0][0]} -> {openwrt[-1][0]}:")
        print(f"  console:  {base_url}/ui/#/diff?base={base_job.id}&target={target_job.id}")
        print(f"  JSON:     {base_url}/diff?base={base_job.id}&target={target_job.id}")
    else:
        print("\n(need two OpenWrt jobs for a release diff; only one is present)")

    newest = resolved[-1][2]
    print()
    print("n8n (make n8n-up, then import n8n/*.json): http://127.0.0.1:5678")
    print("  intake:       POST http://127.0.0.1:5678/webhook/firmsift-intake  (url + sha256)")
    print("  review card:  built from this job's undecided CVEs and high findings")
    print("  record a decision (what the card's approve/dismiss link does):")
    print(f"    curl -X POST {base_url}/jobs/{newest.id}/reviews \\")
    print('      -H "content-type: application/json" \\')
    print('      -d \'{"kind":"hygiene","ref":"demo.rule","decision":"dismiss","reviewer":"you"}\'')
    print(f"    then: {base_url}/jobs/{newest.id}/reviews")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
