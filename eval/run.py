"""Evaluation run (ADR 0009): truth, four baselines and metrics for every image.

For each image in ``eval/corpus/images.csv`` it takes the latest succeeded job (``make
eval-data`` makes them), re-runs the reachability filter on the kept volume, labels every
version-matched CVE with ground truth, scores the four baselines and writes:

- ``eval/reports/eval/<label>.json``: counts, scores, confusion table, misses, checks;
- ``eval/reports/eval/truth-<label>.csv``: one row per unique CVE.

``eval/report.py`` turns those into ``eval/reports/report.md``. It never downloads: missing
reference data or build truth is an error that names ``make eval-data``.

    uv run python eval/run.py [--only LABEL] [--out-dir eval/reports/eval] [--no-grype]
"""

from __future__ import annotations

import argparse
import csv
import subprocess
import sys
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from firmsift.config import Settings
from firmsift.corpus import DEFAULT_CORPUS, load_corpus
from firmsift.evaluation import buildtruth, metrics, truth
from firmsift.evaluation.baselines import (
    basename_index,
    emba_decisions,
    file_exports_index,
)
from firmsift.evaluation.chain import Entry, entries
from firmsift.evaluation.collect import (
    EvalError,
    ImageData,
    collect,
    descriptions,
    dump,
    firmware_symbols,
    kernel_refdata,
    run_grype,
)
from firmsift.reachability import refdata
from firmsift.reachability.kernel import opaque_makefiles, shipped_modules
from firmsift.reachability.stage import FILTER_VERSION, headline
from firmsift.schemas import Verdict
from firmsift.store import jobs
from firmsift.store.db import connect, migrate

SNAPSHOT = "b369373970a317f5"  # the CVE matching baselines' NVD snapshot; every image uses it
REPO = Path(__file__).resolve().parent.parent
GROUNDTRUTH = REPO / "eval" / "groundtruth"
BASELINE_CVES = {
    "openwrt-19.07.10-archer-c7-v2": REPO
    / "eval/baselines/prefilter-openwrt-19.07.10-archer-c7-v2.csv",
    "openwrt-24.10.8-archer-c7-v2": REPO
    / "eval/baselines/prefilter-openwrt-24.10.8-archer-c7-v2.csv",
}
# ------------------------------------------------------------------ ground truth


def hand_truth(label: str) -> dict[tuple[str, str], tuple[truth.Shipped, str]]:
    path = GROUNDTRUTH / "userland-parts.csv"
    out: dict[tuple[str, str], tuple[truth.Shipped, str]] = {}
    if not path.is_file():
        return out
    with path.open(newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            if row["image"] == label:
                state = row["truth"]
                if state not in ("shipped", "not_shipped", "unknown"):
                    raise EvalError(f"userland-parts.csv: bad truth {state!r}")
                out[(row["component"], row["cve"])] = (state, f"hand-checked: {row['evidence']}")  # type: ignore[assignment]
    return out


def truth_inputs(
    e: Entry,
    data: ImageData,
    ref: Mapping[str, Any] | None,
    later: list[truth.Later],
    settings: Settings,
) -> tuple[truth.ImageTruthInputs, dict[str, Any]]:
    root = settings.refdata_dir
    index = buildtruth.load_index(root, e.release) if e.release else None
    meta: dict[str, Any] = {"kind": "none"}
    modules = frozenset(shipped_modules(data.image_modules()))
    vulns = (ref or {}).get("vulns") or {}
    backports = (ref or {}).get("backports_tree")
    inp = truth.ImageTruthInputs(
        kind="none",
        build=None,
        image_modules=modules,
        vulns=vulns,
        versions=data.versions,
        later=later,
        backports_files=frozenset(backports["files"]) if backports else None,
        hand=hand_truth(e.label),
    )
    if index is None:
        if e.release is not None and e.release in buildtruth.load_artefacts():
            raise EvalError(f"no build truth for {e.release}: run `make eval-data`")
        return inp, meta
    meta = buildtruth.summary(index)
    if index["kind"] == "dwarf":
        inp.kind, inp.build = "dwarf", index
        if ref is not None:
            trees = {"linux": ref.get("linux_tree"), "linux-backports": backports}
            inp.makefiles = {c: t["kbuild"] for c, t in trees.items() if t and "kbuild" in t}
    else:
        if ref is None:
            raise EvalError(f"{e.label}: config truth needs the kernel reference data")
        if index.get("linux_version") != data.versions.get("linux"):
            raise EvalError(
                f"{e.label}: SDK kernel {index.get('linux_version')} is not the image's"
            )
        owrt = ref["owrt"]
        inp.kind = "config"
        inp.linux_kbuild = truth.config_kbuild(
            ref["linux_tree"],
            index["config"],
            data.filtering.facts.get("arch") or "mips",
            opaque_makefiles(owrt.get("kernel_patched", [])),
        )
        inp.linux_added = frozenset(owrt.get("kernel_added", []))
    return inp, meta


def validate_build_truth(
    inp: truth.ImageTruthInputs, ref: Mapping[str, Any] | None, names: Sequence[str] | None
) -> dict[str, Any]:
    """Does the build truth agree with the shipped kernel's own export names?"""
    if ref is None or not names:
        return {"status": "skipped"}
    exports = ref["linux_tree"].get("exports", {})
    by_file: dict[str, set[str]] = defaultdict(set)
    for sym, where in exports.items():
        if len(where) == 1:
            by_file[where[0]].add(sym)
    seen = set(names)
    counts: Counter[str] = Counter()
    disagree: list[dict[str, Any]] = []
    for path in sorted(by_file):
        if inp.kind == "dwarf" and inp.build is not None:
            builtin = path in set(inp.build.get("builtin", ()))
            known = True
        elif inp.kind == "config" and inp.linux_kbuild is not None:
            if path not in inp.linux_kbuild.files:
                continue
            st = inp.linux_kbuild.file_state(path).state
            known, builtin = st in ("y", "n", "m"), st == "y"
        else:
            return {"status": "skipped"}
        if not known:
            continue
        hit = bool(by_file[path] & seen)
        counts[f"{'built_in' if builtin else 'not_built_in'}_{'seen' if hit else 'not_seen'}"] += 1
        if builtin != hit and len(disagree) < 30:
            disagree.append(
                {"path": path, "truth_built_in": builtin, "exports": sorted(by_file[path])[:3]}
            )
    agree = counts["built_in_seen"] + counts["not_built_in_not_seen"]
    total = sum(counts.values())
    return {
        "status": "ok",
        "counts": dict(sorted(counts.items())),
        "agreement": metrics.ratio(agree, total),
        "disagreements": disagree,
    }


# ---------------------------------------------------------------------- scoring


def cve_verdicts(verdicts: Sequence[Verdict]) -> tuple[dict[str, str], set[str]]:
    """Per CVE: the filter's combined verdict, and the set the filter keeps."""
    by: dict[str, list[Verdict]] = defaultdict(list)
    for v in verdicts:
        by[v.cve_id].append(v)
    out: dict[str, str] = {}
    kept: set[str] = set()
    for cve, vs in by.items():
        if all(v.downgraded for v in vs):
            out[cve] = "downgraded:" + "+".join(sorted({v.verdict for v in vs}))
        else:
            order = ["reachable", "present", "undecided"]
            best = min((v.verdict for v in vs if not v.downgraded), key=order.index)
            out[cve] = f"kept:{best}"
            kept.add(cve)
    return out, kept


def planted_checks(
    data: ImageData,
    kept: Mapping[str, set[str]],
    descs: Mapping[str, str],
    grype_pkgs: Mapping[str, list[str]],
) -> list[dict[str, Any]]:
    """IoTGoat's documented vulnerabilities (eval/groundtruth/iotgoat-planted.csv)."""
    path = GROUNDTRUTH / "iotgoat-planted.csv"
    rows = list(csv.DictReader(path.open(newline="", encoding="utf-8")))
    matched = data.matched()
    versions = data.versions
    out = []
    for row in rows:
        comp, check = row["component"], row["check"]
        want: set[str] = set()
        if check == "cve":
            want = {row["cve"]}
        elif check == "overflow_cves":
            want = {c for c in matched.get(comp, ()) if "overflow" in descs.get(c, "").lower()}
        elif check != "component_cves":
            raise EvalError(f"iotgoat-planted.csv: unknown check {check!r}")
        result: dict[str, Any] = {
            "id": row["id"],
            "statement": row["statement"],
            "check": check,
            "component": comp,
            "version": versions.get(comp),
            "want": sorted(want),
            "baselines": {},
        }
        for name, k in kept.items():
            if check == "component_cves":
                if name == "grype":
                    hit = sorted(
                        c
                        for c, pkgs in grype_pkgs.items()
                        if any(p.split(" ")[0] == row["grype_package"] for p in pkgs)
                    )
                else:
                    hit = sorted(set(matched.get(comp, ())) & k)
                ok = bool(hit) and (name == "grype" or comp in versions)
                result["baselines"][name] = {"pass": ok, "kept": len(hit)}
            else:
                got = sorted(want & k)
                ok = bool(want) and got == sorted(want)
                result["baselines"][name] = {"pass": ok, "kept": len(got), "of": len(want)}
        out.append(result)
    return out


def run_image(  # noqa: PLR0915 - one image's whole evaluation, step by step
    e: Entry,
    data: ImageData,
    later: list[truth.Later],
    settings: Settings,
    conn: Any,
    grype: bool,
) -> tuple[dict[str, Any], list[dict[str, str]]]:
    ref = kernel_refdata(settings, data)
    inp, bt_meta = truth_inputs(e, data, ref, later, settings)
    pairs = sorted(
        {(m.component, m.cve_id) for m in data.matches if m.match_kind in ("exact", "in_range")}
    )
    labels = truth.label_image(pairs, inp)
    cve_comps = data.cve_components()
    userland = {c for c, comps in cve_comps.items() if not comps & {"linux", "linux-backports"}}
    sets = metrics.sets_from_labels({c: t.label for c, t in labels.items()}, userland)

    verdict_of, filter_kept = cve_verdicts(data.verdicts)
    abl_of, abl_kept = cve_verdicts(data.ablation) if data.ablation else ({}, set())

    descs = descriptions(settings, SNAPSHOT, sorted(sets.universe))
    kernel_inp = None
    if ref is not None:
        tree = ref["linux_tree"]
        kernel_inp = {
            "files": frozenset(tree["files"]),
            "by_basename": basename_index(tree["files"]),
            "exports": file_exports_index(tree.get("exports", {})),
            "symbols": firmware_symbols(conn, data),
            "arch": data.filtering.facts.get("arch") or "mips",
        }
    emba = emba_decisions(
        cve_comps, descs, kernel=kernel_inp, applets=data.filtering.facts.get("applets")
    )
    emba_verified = {c for c, d in emba.items() if d.verified}
    emba_neg = {c for c, d in emba.items() if not d.negative}

    grype_meta: dict[str, Any] = {"status": "skipped"}
    grype_cves: set[str] = set()
    grype_pkgs: dict[str, list[str]] = {}
    if grype:
        try:
            g, raw = run_grype(data.job, data.files, settings.data_dir / "eval")
            grype_cves, grype_pkgs = set(g.cves), g.cves
            grype_meta = {
                "status": "ok",
                "db_built": g.db_built,
                "db_schema": g.db_schema,
                "matches": g.matches,
                "raw": str(raw.name),
            }
        except EvalError as exc:
            grype_meta = {"status": "error", "error": str(exc)}

    kept_sets: dict[str, set[str]] = {
        "firmsift_nofilter": set(sets.universe),
        "emba_verified_only": emba_verified,
        "emba_negatives": emba_neg,
        "filter": filter_kept,
    }
    if grype_meta.get("status") == "ok":
        kept_sets = {"grype": grype_cves, **kept_sets}
    scores = {name: metrics.score(k, sets) for name, k in kept_sets.items()}

    label_counts = Counter(t.label for t in labels.values())
    source_counts = Counter(f"{t.label}:{t.source}" for t in labels.values())
    by_verdict = metrics.confusion(verdict_of, {c: t.label for c, t in labels.items()})
    misses = []
    vmap: dict[str, list[Verdict]] = defaultdict(list)
    for v in data.verdicts:
        vmap[v.cve_id].append(v)
    for cve in scores["filter"]["shipped_dropped"]:
        t = labels[cve]
        misses.append(
            {
                "cve": cve,
                "truth": t.label,
                "fixed_later": t.fixed_later,
                "truth_why": t.why[:300],
                "filter": [
                    {"component": v.component, "verdict": v.verdict, "why": headline(v)[:300]}
                    for v in sorted(vmap[cve], key=lambda v: v.component)
                ],
            }
        )

    # The ablation: what `unused`/`unreachable` would decide without the dlopen/dlsym guard.
    abl_counts = Counter(
        v.verdict for v in data.ablation if v.component not in ("linux", "linux-backports")
    )
    abl_changed = []
    real_userland = {(v.component, v.cve_id): v.verdict for v in data.verdicts}
    for v in data.ablation:
        if (
            v.verdict in ("unused", "unreachable")
            and real_userland.get((v.component, v.cve_id)) != v.verdict
        ):
            lab = labels.get(v.cve_id)
            abl_changed.append(
                {
                    "component": v.component,
                    "cve": v.cve_id,
                    "verdict": v.verdict,
                    "truth": lab.label if lab else None,
                    "why": headline(v)[:200],
                }
            )

    baseline: dict[str, Any] = {"status": "n/a"}
    if e.label in BASELINE_CVES:
        with BASELINE_CVES[e.label].open(newline="", encoding="utf-8") as fh:
            p3 = {r["cve"] for r in csv.DictReader(fh) if r["match_kind"] in ("exact", "in_range")}
        baseline = {
            "status": "ok" if p3 == set(sets.universe) else "MISMATCH",
            "baseline_unique": len(p3),
            "universe": len(sets.universe),
        }

    filt = data.filtering.summary
    report: dict[str, Any] = {
        "label": e.label,
        "release": e.release,
        "image": {
            "name": e.image.name,
            "url": e.image.url,
            "sha256": e.image.sha256,
            "size": e.image.size,
            "hash_source": e.image.hash_source,
        },
        "job": str(data.job.id),
        "filter_version": FILTER_VERSION,
        "snapshot": SNAPSHOT,
        "versions": {
            k: data.versions[k]
            for k in sorted(data.versions)
            if k in ("linux", "linux-backports", "busybox", "dnsmasq", "openwrt")
        },
        "reference": filt.get("reference"),
        "build_truth": bt_meta,
        "build_truth_check": validate_build_truth(
            inp, ref, data.filtering.facts.get("kernel_symbols")
        ),
        "baseline_check": baseline,
        "pairs": len(pairs),
        "universe": len(sets.universe),
        "userland_cves": len(sets.userland),
        "labels": dict(sorted(label_counts.items())),
        "label_sources": dict(sorted(source_counts.items())),
        "scores": scores,
        "filter_confusion": by_verdict,
        "filter_tiers": filt.get("verdicts"),
        "filter_limits": filt.get("limits", []),
        "kernel_validation": (filt.get("kernel_validation") or {}).get("agreement"),
        "misses": misses,
        "ablation": {
            "userland_verdicts": dict(sorted(abl_counts.items())),
            "would_change": sorted(abl_changed, key=lambda r: (r["component"], r["cve"])),
            "dlopen_users": (filt.get("userland") or {}).get("dlopen_users"),
            "dlsym_users": (filt.get("userland") or {}).get("dlsym_users"),
        },
        "grype": grype_meta,
        "emba": dict(sorted(Counter(d.why for d in emba.values()).items())),
    }
    if e.release is None:
        report["planted"] = planted_checks(data, kept_sets, descs, grype_pkgs)

    rows = []
    for cve, t in labels.items():
        rows.append(
            {
                "cve": cve,
                "label": t.label,
                "shipped": t.shipped,
                "fixed_later": t.fixed_later,
                "truth_source": t.source,
                "components": "+".join(sorted(cve_comps.get(cve, ()))),
                "filter": verdict_of.get(cve, ""),
                "filter_ablation": abl_of.get(cve, ""),
                "emba": "verified"
                if cve in emba_verified
                else ("negative" if cve not in emba_neg else "unverified"),
                "grype": "yes" if cve in grype_cves else "no",
                "why": t.why[:240],
            }
        )
    _ = abl_kept
    return report, rows


ROW_FIELDS = (
    "cve",
    "label",
    "shipped",
    "fixed_later",
    "truth_source",
    "components",
    "filter",
    "filter_ablation",
    "emba",
    "grype",
    "why",
)


def git_commit() -> str:
    try:
        head = subprocess.run(
            ["git", "rev-parse", "HEAD"],  # noqa: S607 - git from PATH
            cwd=REPO,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        dirty = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=no"],  # noqa: S607
            cwd=REPO,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"
    return head + ("+dirty" if dirty else "")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    parser.add_argument("--out-dir", type=Path, default=REPO / "eval" / "reports" / "eval")
    parser.add_argument("--only", action="append", help="label(s) to write (all are collected)")
    parser.add_argument("--no-grype", action="store_true")
    args = parser.parse_args(argv)
    settings = Settings()
    from firmsift.__main__ import _find_job  # noqa: PLC0415 - the CLI's job lookup

    chain = entries(load_corpus(args.corpus))
    collected: dict[str, ImageData] = {}
    with connect(settings.database_url) as conn:
        migrate(conn)
        for e in chain:
            job = jobs.latest_succeeded(conn, e.image.sha256) or _find_job(conn, e.image.name)
            if job is None:
                print(f"{e.label}: no finished job: run `make eval-data`", file=sys.stderr)
                return 1
            print(f"{e.label}: job {job.id}", flush=True)
            try:
                data = collect(conn, job, settings)
            except EvalError as exc:
                print(f"{e.label}: {exc}", file=sys.stderr)
                return 1
            snaps = {m.snapshot_id for m in data.matches}
            if snaps - {SNAPSHOT}:
                print(
                    f"{e.label}: matched against {sorted(snaps)}, not {SNAPSHOT}: "
                    f"run `make match JOB={job.id} SNAPSHOT={SNAPSHOT}`",
                    file=sys.stderr,
                )
                return 1
            collected[e.label] = data

        laters: dict[str, list[truth.Later]] = {}
        openwrt = [e for e in chain if e.release]
        for i, e in enumerate(openwrt):
            laters[e.label] = [
                truth.Later(
                    x.release or "", collected[x.label].versions, collected[x.label].matched()
                )
                for x in openwrt[i + 1 :]
            ]
        index: list[dict[str, Any]] = []
        for e in chain:
            if args.only and e.label not in args.only:
                continue
            try:
                report, rows = run_image(
                    e,
                    collected[e.label],
                    laters.get(e.label, []),
                    settings,
                    conn,
                    not args.no_grype,
                )
            except EvalError as exc:
                print(f"{e.label}: {exc}", file=sys.stderr)
                return 1
            dump(args.out_dir / f"{e.label}.json", report)
            with (args.out_dir / f"truth-{e.label}.csv").open(
                "w", newline="", encoding="utf-8"
            ) as fh:
                w = csv.DictWriter(fh, fieldnames=ROW_FIELDS, lineterminator="\n")
                w.writeheader()
                w.writerows(rows)
            f = report["scores"]["filter"]
            print(
                f"  universe {report['universe']}  labels {report['labels']}  "
                f"filter recall {f['recall']['kept']}/{f['recall']['of']}  "
                f"fp removed {f['fp_removed']['removed']}/{f['fp_removed']['of']}  "
                f"misses {len(report['misses'])}",
                flush=True,
            )
            index.append({"label": e.label, "file": f"{e.label}.json"})
    manifest = refdata.Manifest.load(settings.refdata_dir)
    dump(
        args.out_dir / "run.json",
        {
            "commit": git_commit(),
            "filter_version": FILTER_VERSION,
            "snapshot": SNAPSHOT,
            "images": index,
            "refdata": {
                k: {kk: vv for kk, vv in v.items() if kk not in ("recorded", "feeds")}
                for k, v in sorted(manifest.items.items())
            },
            "tools": {
                "syft": "anchore/syft:v1.57.2",
                "grype": "anchore/grype:v0.122.1",
                "unblob": settings.unblob_image,
                "ghidra": settings.ghidra_image,
            },
            "command": "make eval",
        },
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
