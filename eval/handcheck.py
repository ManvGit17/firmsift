"""Inputs for the hand-check in docs/evaluation.md, read from `make eval`'s truth CSVs.

Prints, as Markdown:
- one sample CVE per (filter verdict, truth label, truth source) class, the one with the
  lowest SHA-256 of ``<image label><CVE id>`` (deterministic, not cherry-picked);
- the ``ath10k`` blind spot: negatives whose evidence names ath10k files while the image
  ships the out-of-tree ``ath10k-ct`` fork, and the recall bound if all of the downgraded
  ones were real misses.

    uv run python eval/handcheck.py [--dir eval/reports/eval]
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
from pathlib import Path

DEFAULT = Path(__file__).resolve().parent / "reports" / "eval"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dir", type=Path, default=DEFAULT)
    args = ap.parse_args(argv)
    picked: dict[tuple[str, str, str], tuple[str, str, dict[str, str]]] = {}
    ath10k: dict[str, list[tuple[str, str]]] = {}
    positives = kept_positives = 0
    for f in sorted(args.dir.glob("truth-openwrt-*.csv")):
        label = f.stem.removeprefix("truth-")
        data = json.loads((args.dir / f"{label}.json").read_text(encoding="utf-8"))
        rec = data["scores"]["filter"]["recall"]
        positives += rec["of"]
        kept_positives += rec["kept"]
        with f.open(newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                key = (row["filter"], row["label"], row["truth_source"])
                h = hashlib.sha256((label + row["cve"]).encode()).hexdigest()
                if key not in picked or h < picked[key][0]:
                    picked[key] = (h, label, row)
                if "ath10k" in row["why"] and row["label"] == "negative":
                    ath10k.setdefault(label, []).append((row["cve"], row["filter"]))
    print("| Filter verdict | Truth | Source | Image | CVE | Truth evidence |")
    print("|---|---|---|---|---|---|")
    for key in sorted(picked):
        _, label, row = picked[key]
        why = row["why"].replace("|", "/")[:220]
        print(f"| {key[0]} | {key[1]} | {key[2]} | {label} | {row['cve']} | {why} |")
    print()
    down = [(lab, c) for lab, rows in ath10k.items() for c, v in rows if v.startswith("down")]
    print(f"ath10k negatives: {sum(len(v) for v in ath10k.values())}, downgraded: {len(down)}")
    for lab, cve in down:
        print(f"- {lab} {cve}")
    worst = positives + len(down)
    share = kept_positives / worst
    print(f"recall if all were real misses: {kept_positives}/{worst} = {share:.4f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
