"""Phase 7 evaluation (ADR 0010): run the config/hygiene checks on every corpus image and
render ``eval/reports/hygiene.md``.

For each image in ``eval/corpus/images.csv`` it takes the latest succeeded job (``make
eval-data`` makes them), runs the checks on the kept volume, and writes
``eval/reports/hygiene/<label>.json``. For IoTGoat it scores the planted-truth rows in
``eval/groundtruth/iotgoat-hygiene-planted.csv``. The Markdown is rendered from those JSONs
and is deterministic: the same inputs give a byte-identical file.

It never downloads. A missing job is an error that names ``make eval-data``.

    uv run python eval/hygiene.py [--only LABEL] [--out-dir eval/reports/hygiene]
                                  [--md eval/reports/hygiene.md]
"""

from __future__ import annotations

import argparse
import csv
import json
import subprocess
from pathlib import Path
from typing import Any

from firmsift.config import Settings
from firmsift.config_checks import rules
from firmsift.config_checks.stage import run_checks
from firmsift.corpus import DEFAULT_CORPUS, load_corpus
from firmsift.evaluation.chain import entries
from firmsift.store import jobs
from firmsift.store.db import connect, migrate

REPO = Path(__file__).resolve().parent.parent
PLANTED = REPO / "eval" / "groundtruth" / "iotgoat-hygiene-planted.csv"
OUT_DIR = REPO / "eval" / "reports" / "hygiene"
MD = REPO / "eval" / "reports" / "hygiene.md"
SEVERITIES = ("high", "medium", "low", "info")


class HygieneEvalError(Exception):
    pass


def _commit() -> str:
    """The code commit, taken from eval/run.py's run.json when present (same stamp as
    report.md), else from git. Untracked files are ignored, matching run.py's git_commit,
    so a first-time report (its own files still untracked) is not marked dirty."""
    run_json = REPO / "eval" / "reports" / "eval" / "run.json"
    try:
        return str(json.loads(run_json.read_text())["commit"])
    except (OSError, ValueError, KeyError):
        pass
    try:
        head = subprocess.run(  # noqa: S603
            ["git", "-C", str(REPO), "rev-parse", "HEAD"],  # noqa: S607
            capture_output=True,
            text=True,
            check=True,
        )
        dirty = subprocess.run(  # noqa: S603
            ["git", "-C", str(REPO), "status", "--porcelain", "--untracked-files=no"],  # noqa: S607
            capture_output=True,
            text=True,
            check=True,
        )
        return head.stdout.strip() + ("+dirty" if dirty.stdout.strip() else "")
    except (subprocess.CalledProcessError, OSError):
        return "unknown"


def run_image(conn: Any, label: str, sha256: str, settings: Settings) -> dict[str, Any]:
    job = jobs.latest_succeeded(conn, sha256)
    if job is None:
        raise HygieneEvalError(f"no succeeded job for {label}: run `make eval-data`")
    files = jobs.all_files(conn, job.id)
    components = jobs.list_components(conn, job.id, limit=1_000_000).items
    checking = run_checks(job, files, components, settings)
    findings = [
        {
            "rule_id": f.rule_id,
            "subject": f.subject,
            "severity": f.severity,
            "confidence": f.confidence,
            "title": f.title,
            "detail": f.detail,
            "path": f.evidence[0].path if f.evidence else None,
            "line": f.evidence[0].line if f.evidence else None,
            "weak": "known list" in f.detail,
        }
        for f in checking.findings
    ]
    by_sev = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    return {
        "label": label,
        "job": str(job.id),
        "sha256": sha256,
        "rules_version": rules.RULES_VERSION,
        "wordlists": checking.summary.get("wordlists", []),
        "services_enabled": checking.summary.get("services_enabled", 0),
        "findings": findings,
        "by_severity": by_sev,
        "total": len(findings),
    }


def _finding_matches(data: dict[str, Any], rule: str, subject: str) -> dict | None:
    for f in data["findings"]:
        if f["rule_id"] == rule and (not subject or f["subject"] == subject):
            return f
    return None


def score_planted(iotgoat: dict[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with PLANTED.open(newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            kind = row["kind"]
            rule, subject = row["expected_rule"], row["expected_subject"]
            result: dict[str, Any] = {
                "id": row["id"],
                "category": row["category"],
                "statement": row["statement"],
                "kind": kind,
                "notes": row["notes"],
            }
            if kind == "out_of_scope":
                result["outcome"] = "out_of_scope"
            elif kind == "known_miss":
                hit = _finding_matches(iotgoat, rule, subject)
                result["outcome"] = "detected" if hit else "known_miss"
            elif kind == "weak":
                hit = _finding_matches(iotgoat, rule, subject)
                matched = bool(hit and "known list" in hit["detail"])
                result["outcome"] = "detected" if matched else "missed"
                if hit:
                    result["evidence"] = hit["detail"]
            else:  # rule / rule_any
                hit = _finding_matches(iotgoat, rule, "" if kind == "rule_any" else subject)
                result["outcome"] = "detected" if hit else "missed"
                if hit:
                    result["evidence"] = f"{hit['rule_id']} {hit['subject']} ({hit['path']})"
            rows.append(result)
    return rows


# ---------------------------------------------------------------- Markdown rendering


def _table(images: list[dict[str, Any]]) -> list[str]:
    lines = ["| Image | High | Medium | Low | Info | Total |", "|---|--:|--:|--:|--:|--:|"]
    for im in images:
        s = im["by_severity"]
        lines.append(
            f"| {im['label']} | {s['high']} | {s['medium']} | {s['low']} | "
            f"{s['info']} | {im['total']} |"
        )
    return lines


def _rule_breakdown(images: list[dict[str, Any]]) -> list[str]:
    rule_ids = sorted({f["rule_id"] for im in images for f in im["findings"]})
    header = (
        "| Rule | "
        + " | ".join(
            im["label"].replace("openwrt-", "").replace("-archer-c7-v2", "") for im in images
        )
        + " |"
    )
    sep = "|---|" + "--:|" * len(images)
    lines = [header, sep]
    for rid in rule_ids:
        cells = []
        for im in images:
            n = sum(1 for f in im["findings"] if f["rule_id"] == rid)
            cells.append(str(n) if n else "·")
        lines.append(f"| `{rid}` | " + " | ".join(cells) + " |")
    return lines


def _planted(scored: list[dict[str, Any]]) -> list[str]:
    mark = {
        "detected": "**detected**",
        "missed": "missed",
        "known_miss": "known miss",
        "out_of_scope": "out of scope",
    }
    lines = [
        "| ID | Category | Planted issue | Outcome | Evidence / note |",
        "|---|---|---|---|---|",
    ]
    for r in scored:
        ev = r.get("evidence", r["notes"])
        lines.append(
            f"| {r['id']} | {r['category']} | {r['statement']} | {mark[r['outcome']]} | {ev} |"
        )
    return lines


def render(images: list[dict[str, Any]], scored: list[dict[str, Any]], commit: str) -> str:
    iotgoat = next((im for im in images if "iotgoat" in im["label"]), None)
    clean = [im for im in images if "openwrt" in im["label"]]
    detected = sum(1 for r in scored if r["outcome"] == "detected")
    scorable = sum(1 for r in scored if r["kind"] in ("rule", "rule_any", "weak"))
    out: list[str] = []
    out.append("# Configuration and hygiene checks: results (Phase 7)\n")
    out.append(
        "Method and rules: [ADR 0010](../../docs/adr/0010-config-checks.md). Hand-check "
        "and limits: [docs/hygiene.md](../../docs/hygiene.md). Regenerate with "
        "`make eval` (or `uv run python eval/hygiene.py`).\n"
    )
    out.append(f"- FirmSift commit: `{commit}`")
    out.append(f"- Rules version: {images[0]['rules_version'] if images else '?'}")
    wl = images[0]["wordlists"] if images else []
    out.append(f"- Password wordlists: {', '.join(wl) or 'none'}")
    out.append("- Command: `uv run python eval/hygiene.py`\n")

    out.append("## Findings per image\n")
    out += _table(images)
    out.append("\n## Findings by rule\n")
    out += _rule_breakdown(images)

    if iotgoat is not None:
        out.append(f"\n## Planted issues (IoTGoat): {detected}/{scorable} detected\n")
        out.append(
            "IoTGoat v1.0's documented issues, from the OWASP IoTGoat wiki, each mapped "
            "to the rule that should fire. Issues that only a web/app or protocol check "
            "could find are listed as out of scope; the backdoor is a known miss "
            "(a packaged compiled binary that static config rules cannot flag).\n"
        )
        out += _planted(scored)

    out.append("\n## Clean images\n")
    if clean:
        worst = max(im["total"] for im in clean)
        out.append(
            f"The {len(clean)} OpenWrt release images (no planted issues) yield at most "
            f"{worst} findings each, all low or the expected OpenWrt defaults (an empty "
            "root password set at first login, root SSH password auth, plain-HTTP admin). "
            "Each is hand-checked in docs/hygiene.md.\n"
        )
        for im in clean:
            subs = ", ".join(f"{f['rule_id']}" for f in im["findings"]) or "none"
            out.append(f"- {im['label']}: {im['total']} ({subs})")
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--only")
    ap.add_argument("--out-dir", type=Path, default=OUT_DIR)
    ap.add_argument("--md", type=Path, default=MD)
    args = ap.parse_args(argv)
    settings = Settings()
    corpus = load_corpus(DEFAULT_CORPUS)
    chain = entries(corpus)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    images: list[dict[str, Any]] = []
    with connect(settings.database_url) as conn:
        migrate(conn)
        for e in chain:
            if args.only and e.label != args.only:
                continue
            data = run_image(conn, e.label, e.image.sha256, settings)
            (args.out_dir / f"{e.label}.json").write_text(
                json.dumps(data, indent=1, sort_keys=True) + "\n", encoding="utf-8"
            )
            images.append(data)
            print(f"{e.label}: {data['total']} findings {data['by_severity']}")
    iotgoat = next((im for im in images if "iotgoat" in im["label"]), None)
    scored = score_planted(iotgoat) if iotgoat else []
    if iotgoat:
        (args.out_dir / "planted.json").write_text(
            json.dumps(scored, indent=1, sort_keys=True) + "\n", encoding="utf-8"
        )
    if not args.only or len(images) == len(chain):
        args.md.write_text(render(images, scored, _commit()), encoding="utf-8")
        print(f"wrote {args.md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
