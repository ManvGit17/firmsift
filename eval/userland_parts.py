"""Write eval/groundtruth/userland-parts.csv: build truth for part-level userland verdicts.

The filter downgrades a userland CVE when the fix touches only a part of the component
that the image doesn't ship (``pppdump``, U-Boot's ``u-boot.bin``) or only an OpenWrt
package that isn't installed. Version data can't say whether that part ships, so this
script checks each such verdict against the job's own file inventory and writes one row
per (image, component, CVE) with the evidence. Rows are reviewed by hand before commit
(docs/evaluation.md); a verdict whose evidence doesn't fit a known shape is written as
``unknown`` so the truth never takes the filter's word for it.

    uv run python eval/userland_parts.py [--out eval/groundtruth/userland-parts.csv]
"""

from __future__ import annotations

import argparse
import csv
import posixpath
import sys
from pathlib import Path

from firmsift.config import Settings
from firmsift.corpus import DEFAULT_CORPUS, load_corpus
from firmsift.evaluation.chain import Entry, entries
from firmsift.schemas import Verdict
from firmsift.store import jobs, verdicts
from firmsift.store.db import connect

OUT = Path(__file__).resolve().parent / "groundtruth" / "userland-parts.csv"
FIELDS = ["image", "component", "cve", "truth", "evidence"]
KERNEL = ("linux", "linux-backports")


def installed(names: set[str], files: list[str], package: str) -> bool:
    markers = {
        f"usr/lib/opkg/info/{package}.control",
        f"lib/apk/packages/{package}.list",
    }
    return bool(markers & set(files)) or package in names


def row(e: Entry, v: Verdict, files: list[str]) -> dict[str, str]:
    names = {posixpath.basename(f) for f in files}
    ev = v.evidence
    base = {"image": e.label, "component": v.component, "cve": v.cve_id}
    parts: dict[str, str] = ev.get("parts") or {}
    projects: list[str] = (ev.get("fix") or {}).get("projects") or []
    if parts:
        shipped = sorted({p for p in parts.values() if p in names})
        touched = ", ".join(sorted(parts))
        if shipped:
            return base | {"truth": "shipped", "evidence": f"{', '.join(shipped)} is in the image"}
        bins = ", ".join(sorted(set(parts.values())))
        return base | {
            "truth": "not_shipped",
            "evidence": f"fix touches only {touched} (built into {bins}); "
            f"no {bins} among the image's {len(files)} files",
        }
    if projects:
        present = [p for p in projects if installed(names, files, p)]
        if present:
            return base | {"truth": "shipped", "evidence": f"package {present[0]} is installed"}
        return base | {
            "truth": "not_shipped",
            "evidence": f"fix is only in OpenWrt package(s) {', '.join(projects)}; "
            "no package database entry or file of that name in the image",
        }
    return base | {"truth": "unknown", "evidence": f"not a part-level verdict: {v.verdict}"}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, default=OUT)
    args = ap.parse_args(argv)
    settings = Settings()
    rows: list[dict[str, str]] = []
    with connect(settings.database_url) as conn:
        for e in entries(load_corpus(DEFAULT_CORPUS)):
            job = jobs.latest_succeeded(conn, e.image.sha256)
            if job is None:
                print(f"{e.label}: no succeeded job; run `make eval-data`", file=sys.stderr)
                return 1
            files = sorted(f.rootfs_path or f.path for f in jobs.all_files(conn, job.id))
            for v in verdicts.all_for_job(conn, job.id):
                if v.component in KERNEL or not v.downgraded:
                    continue
                rows.append(row(e, v, files))
    rows.sort(key=lambda r: (r["image"], r["component"], r["cve"]))
    with args.out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, FIELDS, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    print(f"wrote {len(rows)} rows to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
