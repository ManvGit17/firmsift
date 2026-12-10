"""FirmSift command line: migrations, the intake API, the worker, SBOMs, NVD sync, CVEs."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Any
from uuid import UUID

from firmsift import __version__
from firmsift.config import Settings


def _migrate(settings: Settings) -> int:
    from firmsift.store.db import connect, migrate  # noqa: PLC0415 - keep --version fast

    with connect(settings.database_url) as conn:
        applied = migrate(conn)
    print(f"applied: {', '.join(applied) or 'nothing (up to date)'}")
    return 0


def _api(settings: Settings, host: str, port: int) -> int:
    import uvicorn  # noqa: PLC0415

    from firmsift.intake.api import create_app  # noqa: PLC0415

    uvicorn.run(create_app(settings), host=host, port=port)
    return 0


def _worker(settings: Settings, once: bool) -> int:
    from firmsift.unpack.worker import run_worker  # noqa: PLC0415

    return run_worker(settings, once=once)


def _purge(settings: Settings, job_id: UUID) -> int:
    from firmsift.unpack.sandbox import volume_remove  # noqa: PLC0415
    from firmsift.unpack.unblob import volume_name  # noqa: PLC0415

    removed = volume_remove(volume_name(job_id))
    print(f"{volume_name(job_id)}: {'removed' if removed else 'not removed'}")
    return 0 if removed else 1


def _print_components(summary: dict[str, Any], components: list[Any]) -> None:
    for c in components:
        cpe = c.cpe or "-"
        print(f"  {c.confidence:4.2f}  {c.name:<22} {c.version or '?':<14} {c.cpe_source:<8} {cpe}")
    keys = ("components", "with_cpe", "unmapped", "confidence", "version_conflicts")
    print("summary:", json.dumps({k: summary.get(k) for k in keys}))
    for gap in summary.get("coverage_gaps", []):
        print(f"coverage gap: {gap}")


def _identify(settings: Settings, job_id: UUID) -> int:
    from firmsift.store import jobs  # noqa: PLC0415
    from firmsift.store.db import connect  # noqa: PLC0415
    from firmsift.unpack.unblob import StageError  # noqa: PLC0415
    from firmsift.unpack.worker import reidentify  # noqa: PLC0415

    with connect(settings.database_url) as conn:
        job = jobs.get_job(conn, job_id)
        if job is None:
            print(f"job {job_id} not found", file=sys.stderr)
            return 1
        try:
            summary = reidentify(conn, job, settings)
        except StageError as exc:
            print(f"{exc.code}: {exc.message}", file=sys.stderr)
            return 1
        _print_components(summary, jobs.list_components(conn, job_id, limit=5000).items)
    return 0


def _resolve_image(image: str) -> Path | None:
    from firmsift.corpus import data_dir  # noqa: PLC0415

    path = Path(image)
    if path.is_file():
        return path
    by_name = data_dir() / image
    return by_name if "/" not in image and by_name.is_file() else None


def _sbom(settings: Settings, image: str, out: Path | None, fresh: bool) -> int:  # noqa: PLR0911
    from firmsift.intake.store import IntakeError, put_stream  # noqa: PLC0415
    from firmsift.schemas import JobSource, JobStatus  # noqa: PLC0415
    from firmsift.store import jobs  # noqa: PLC0415
    from firmsift.store.db import connect, migrate  # noqa: PLC0415
    from firmsift.unpack.sandbox import volume_exists  # noqa: PLC0415
    from firmsift.unpack.unblob import StageError, volume_name  # noqa: PLC0415
    from firmsift.unpack.worker import process_job, reidentify  # noqa: PLC0415

    path = _resolve_image(image)
    if path is None:
        print(f"{image}: not a file, nor an image in the corpus data dir", file=sys.stderr)
        return 1
    with connect(settings.database_url) as conn:
        migrate(conn)
        try:
            with path.open("rb") as fh:
                stored = put_stream(fh, settings.store_dir, settings.max_image_bytes)
        except IntakeError as exc:
            print(f"{path}: {exc.message}", file=sys.stderr)
            return 1
        job = None if fresh else jobs.latest_succeeded(conn, stored.sha256)
        if job is not None and volume_exists(volume_name(job.id)):
            print(f"re-identifying job {job.id} (its extracted tree is kept; --fresh to unpack)")
            try:
                reidentify(conn, job, settings)
            except StageError as exc:
                print(f"{exc.code}: {exc.message}", file=sys.stderr)
                return 1
        else:
            created = jobs.create_job(
                conn,
                source=JobSource.UPLOAD,
                sha256=stored.sha256,
                size=stored.size,
                original_name=path.name,
            )
            claimed = jobs.claim(conn, created.id)
            if claimed is None:
                print(f"job {created.id} was taken by a running worker", file=sys.stderr)
                return 1
            print(f"job {claimed.id}: unpacking and identifying {path.name}")
            if process_job(conn, claimed, settings) is not JobStatus.SUCCEEDED:
                failed = jobs.get_job(conn, claimed.id)
                detail = f"{failed.error_code}: {failed.error}" if failed else "unknown"
                print(f"job {claimed.id} failed: {detail}", file=sys.stderr)
                return 1
            job = claimed
        document = jobs.get_sbom(conn, job.id)
        done = jobs.get_job(conn, job.id)
        if document is None or done is None:
            print(f"job {job.id} has no SBOM", file=sys.stderr)
            return 1
        target = out or settings.data_dir / "sboms" / f"{stored.sha256}.cdx.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
        _print_components(
            done.summary.get("identify", {}), jobs.list_components(conn, job.id, limit=5000).items
        )
        print(f"wrote {target} (CycloneDX {document.get('specVersion')}, validated)")
    return 0


def _years(spec: str) -> list[int]:
    """``2002-2026`` or ``2019,2020``."""
    if "-" in spec:
        first, _, last = spec.partition("-")
        return list(range(int(first), int(last) + 1))
    return [int(y) for y in spec.split(",") if y.strip()]


def _nvd_sync(settings: Settings, years: str | None) -> int:
    from firmsift.cve.feeds import FeedError, sync  # noqa: PLC0415

    try:
        info = sync(settings.nvd_dir, years=_years(years) if years else None)
    except FeedError as exc:
        print(f"nvd-sync failed: {exc}", file=sys.stderr)
        return 1
    print(f"snapshot {info.id} ({info.path}) is current")
    print("feeds:", ", ".join(f"{f['year']}@{f['last_modified'][:10]}" for f in info.feeds))
    print("counts:", json.dumps(info.counts))
    return 0


def _find_job(conn: Any, ref: str) -> Any:
    """A job by id, or the latest succeeded job for an image path / corpus image name."""
    from firmsift.store import jobs  # noqa: PLC0415
    from firmsift.streams import sha256_file  # noqa: PLC0415

    try:
        return jobs.get_job(conn, UUID(ref))
    except ValueError:
        pass
    path = _resolve_image(ref)
    if path is None:
        return None
    return jobs.latest_succeeded(conn, sha256_file(path))


def _print_matching(summary: dict[str, Any]) -> None:
    keys = ("snapshot", "pairs", "cves", "version_matched_pairs", "version_matched_cves")
    print("summary:", json.dumps({k: summary.get(k) for k in keys}))
    print("by kind:", json.dumps(summary.get("by_kind")))
    print("version-matched by severity:", json.dumps(summary.get("version_matched_by_severity")))
    for name, kinds in summary.get("per_component", {}).items():
        print(f"  {name:<22} {json.dumps(kinds)}")


def _match(settings: Settings, ref: str, snapshot: str | None, out: Path | None) -> int:
    from firmsift.cve.stage import write_baseline  # noqa: PLC0415
    from firmsift.store.db import connect, migrate  # noqa: PLC0415
    from firmsift.unpack.unblob import StageError  # noqa: PLC0415
    from firmsift.unpack.worker import rematch  # noqa: PLC0415

    with connect(settings.database_url) as conn:
        migrate(conn)
        job = _find_job(conn, ref)
        if job is None:
            print(
                f"{ref}: no such job, and no succeeded job for that image (make sbom)",
                file=sys.stderr,
            )
            return 1
        try:
            matching = rematch(conn, job, settings, snapshot)
        except StageError as exc:
            print(f"{exc.code}: {exc.message}", file=sys.stderr)
            return 1
        print(f"job {job.id}: matched against NVD snapshot {matching.summary['snapshot']}")
        _print_matching(matching.summary)
        if out is not None:
            meta = write_baseline(
                out, matching, image_sha256=job.sha256, image_name=job.original_name
            )
            print(f"wrote {out} and {meta}")
    return 0


def _cves(settings: Settings, ref: str, snapshot: str | None, out: Path | None) -> int:
    from firmsift.store.db import connect  # noqa: PLC0415

    if out is None:
        with connect(settings.database_url) as conn:
            job = _find_job(conn, ref)
        if job is None:
            print(
                f"{ref}: no such job, and no succeeded job for that image (make sbom)",
                file=sys.stderr,
            )
            return 1
        out = settings.data_dir / "cves" / f"{job.sha256}.csv"
    return _match(settings, ref, snapshot, out)


def _analyze(settings: Settings, ref: str, mode: str | None) -> int:
    from firmsift.binary.ghidra import AnalysisError  # noqa: PLC0415
    from firmsift.store import binaries  # noqa: PLC0415
    from firmsift.store.db import connect, migrate  # noqa: PLC0415
    from firmsift.unpack.unblob import StageError  # noqa: PLC0415
    from firmsift.unpack.worker import analyze  # noqa: PLC0415

    with connect(settings.database_url) as conn:
        migrate(conn)
        job = _find_job(conn, ref)
        if job is None:
            print(f"{ref}: no such job, and no succeeded job for that image", file=sys.stderr)
            return 1
        try:
            summary = analyze(conn, job, settings, mode)
        except (StageError, AnalysisError) as exc:
            print(f"analysis failed: {exc}", file=sys.stderr)
            return 1
        print(f"job {job.id}:", json.dumps(summary, sort_keys=True))
        for b in binaries.for_job(conn, job.id):
            s = b.stats
            print(
                f"  {b.status:<8} {b.rootfs_path or b.path:<40} {','.join(b.components):<16}"
                f" functions {s.get('functions', 0):>5}  edges {s.get('edges', 0):>5}"
                f"  indirect {s.get('indirect_sites', 0):>4}  taken {s.get('address_taken', 0):>4}"
            )
    return 0


def _binary(settings: Settings, sha256: str, as_dot: bool) -> int:
    from firmsift.binary.callgraph import dot, reachable  # noqa: PLC0415
    from firmsift.store import binaries  # noqa: PLC0415
    from firmsift.store.db import connect  # noqa: PLC0415

    with connect(settings.database_url) as conn:
        a = binaries.latest(conn, sha256.lower())
    if a is None:
        print(f"{sha256}: no analysis (run `firmsift analyze <job>`)", file=sys.stderr)
        return 1
    if as_dot:
        sys.stdout.write(dot(a))
        return 0
    reach = reachable(a)
    name = {f.address: f.name or f.address for f in a.functions}
    print(f"{a.sha256} {a.kind} {a.status} analyzer {a.analyzer}")
    if a.elf:
        print("elf:", json.dumps(a.elf.model_dump(), sort_keys=True))
    print("stats:", json.dumps(a.stats, sort_keys=True))
    print(f"imports ({len(a.imports)}):", " ".join(a.imports))
    print(f"exports ({len(a.exports)}):", " ".join(a.exports))
    for line in a.limits:
        print("limit:", line)
    status = "decided" if reach.decided else "undecided: every function counts as reachable"
    print(
        f"reachability ({status}): {len(reach.reachable)} reachable,"
        f" {len(reach.unreachable)} unreachable, {len(reach.via_indirect)} only via indirect calls"
    )
    print("call edges:")
    for e in a.edges:
        print(f"  {name.get(e.caller, e.caller)} -> {name.get(e.callee, e.callee)} ({e.kind})")
    return 0


def _refdata(settings: Settings, refs: list[str]) -> int:
    """Fetch the reference data the filter needs for these jobs (default: every finished job)."""
    from firmsift.reachability import refdata  # noqa: PLC0415
    from firmsift.schemas import JobStatus  # noqa: PLC0415
    from firmsift.store import jobs  # noqa: PLC0415
    from firmsift.store.db import connect, migrate  # noqa: PLC0415

    wants = []
    with connect(settings.database_url) as conn:
        migrate(conn)
        if refs:
            found = [_find_job(conn, r) for r in refs]
            if None in found:
                print(
                    "unknown job: "
                    + ", ".join(r for r, j in zip(refs, found, strict=True) if j is None),
                    file=sys.stderr,
                )
                return 1
        else:
            found = [j for j in jobs.list_jobs(conn, limit=1000) if j.status == JobStatus.SUCCEEDED]
        for job in found:
            comps = jobs.list_components(conn, job.id, limit=1_000_000).items
            wants.append(refdata.want_for_job(comps, jobs.all_cves(conn, job.id)))
    report = refdata.sync(
        settings.refdata_dir,
        wants,
        nvd_feeds=sorted((settings.nvd_dir / "feeds").glob("nvdcve-2.0-*.json.gz")),
        unblob_image=settings.unblob_image,
    )
    for line in report.done:
        print(line)
    for line in report.warnings:
        print(f"warning: {line}", file=sys.stderr)
    print(f"reference data in {settings.refdata_dir}")
    return 0


def _filter(settings: Settings, ref: str, out: Path | None) -> int:
    """Re-run the reachability filter and write the filtered CSV (the baseline + verdicts)."""
    import csv  # noqa: PLC0415

    from firmsift.reachability.stage import FILTERED_FIELDS, filtered_rows  # noqa: PLC0415
    from firmsift.store import jobs  # noqa: PLC0415
    from firmsift.store.db import connect, migrate  # noqa: PLC0415
    from firmsift.unpack.unblob import StageError  # noqa: PLC0415
    from firmsift.unpack.worker import refilter  # noqa: PLC0415

    with connect(settings.database_url) as conn:
        migrate(conn)
        job = _find_job(conn, ref)
        if job is None:
            print(f"{ref}: no such job, and no succeeded job for that image", file=sys.stderr)
            return 1
        try:
            filtering = refilter(conn, job, settings)
        except StageError as exc:
            print(f"filter failed: {exc}", file=sys.stderr)
            return 1
        rows = filtered_rows(jobs.all_cves(conn, job.id), filtering.verdicts)
    out = out or settings.data_dir / "cves" / f"{job.sha256}.filtered.csv"
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=FILTERED_FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    s = filtering.summary
    keys = ("pairs", "downgraded", "kept", "downgraded_share", "verdicts", "tiers", "fix_source")
    print(f"job {job.id}:", json.dumps({k: s.get(k) for k in keys}))
    for name, counts in s.get("components", {}).items():
        print(f"  {name:<22} {json.dumps(counts)}")
    validation = s.get("kernel_validation", {})
    if validation.get("status") == "ok":
        print("kernel export check:", json.dumps(validation["counts"]), validation["agreement"])
    for line in s.get("limits", []):
        print(f"limit: {line}")
    print(f"wrote {out}")
    return 0


def _hygiene(settings: Settings, ref: str, out: Path | None) -> int:
    """Re-run the config/hygiene checks on a finished job and print the findings."""
    import csv  # noqa: PLC0415

    from firmsift.store.db import connect, migrate  # noqa: PLC0415
    from firmsift.unpack.unblob import StageError  # noqa: PLC0415
    from firmsift.unpack.worker import recheck  # noqa: PLC0415

    with connect(settings.database_url) as conn:
        migrate(conn)
        job = _find_job(conn, ref)
        if job is None:
            print(f"{ref}: no such job, and no succeeded job for that image", file=sys.stderr)
            return 1
        try:
            checking = recheck(conn, job, settings)
        except StageError as exc:
            print(f"config checks failed: {exc}", file=sys.stderr)
            return 1
    s = checking.summary
    print(
        f"job {job.id}:",
        json.dumps(
            {k: s.get(k) for k in ("findings", "by_severity", "wordlists", "services_enabled")}
        ),
    )
    for f in checking.findings:
        ev = f.evidence[0] if f.evidence else None
        where = f"{ev.path}:{ev.line}" if ev and ev.line else (ev.path if ev else "")
        print(f"  [{f.severity:<6}] {f.rule_id:<22} {f.subject}  ({where})")
        print(f"            {f.detail}")
    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh, lineterminator="\n")
            w.writerow(["rule_id", "subject", "severity", "confidence", "title", "path", "line"])
            for f in checking.findings:
                ev = f.evidence[0] if f.evidence else None
                w.writerow(
                    [
                        f.rule_id,
                        f.subject,
                        f.severity,
                        f.confidence,
                        f.title,
                        ev.path if ev else "",
                        ev.line if ev else "",
                    ]
                )
        print(f"wrote {out}")
    return 0


def _explain(settings: Settings, ref: str, cve: str) -> int:
    """Print the filter's verdicts and evidence for one CVE of a job."""
    from firmsift.store import verdicts  # noqa: PLC0415
    from firmsift.store.db import connect, migrate  # noqa: PLC0415

    with connect(settings.database_url) as conn:
        migrate(conn)
        job = _find_job(conn, ref)
        if job is None:
            print(f"{ref}: no such job, and no succeeded job for that image", file=sys.stderr)
            return 1
        found = verdicts.for_cve(conn, job.id, cve.upper())
    if not found:
        print(f"{cve}: no verdict for job {job.id} (not version-matched, or not filtered)")
        return 1
    for v in found:
        tier = f"tier {v.tier}, {v.confidence}" if v.tier else "no tier"
        print(f"{v.cve_id} {v.component} ({v.bom_ref}): {v.verdict} ({tier})")
        print(f"fix data: {v.fix_source}")
        print(json.dumps(v.evidence, indent=2, sort_keys=True))
    return 0


def _triage(settings: Settings, ref: str, out: Path | None) -> int:
    """Write evidence-grounded triage notes for a finished job's kept findings."""
    from firmsift.store.db import connect, migrate  # noqa: PLC0415
    from firmsift.triage import collect, report  # noqa: PLC0415
    from firmsift.triage.client import Client, LiteLLMClient  # noqa: PLC0415

    if settings.triage_mode == "off":
        print("triage is off (set FIRMSIFT_TRIAGE=template or llm)", file=sys.stderr)
        return 1
    with connect(settings.database_url) as conn:
        migrate(conn)
        job = _find_job(conn, ref)
        if job is None:
            print(f"{ref}: no such job, and no succeeded job for that image", file=sys.stderr)
            return 1
        items = collect.collect(conn, job, settings)
    client: Client | None = None
    if settings.triage_mode == "llm":
        client = LiteLLMClient(settings.triage_model, settings.triage_timeout_s)
    provenance = {
        "writer": settings.triage_mode,
        "min_score": settings.triage_min_score,
        "max_items": settings.triage_max_items,
    }
    rep = report.build(job.id, job.original_name, items, settings.triage_mode, client, provenance)
    text = report.render_markdown(rep)
    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        print(f"wrote {out}")
    else:
        print(text)
    return 0


def _diff(settings: Settings, base_ref: str, target_ref: str, out: Path | None) -> int:
    """Render a release-to-release diff of two finished jobs' kept findings."""
    from firmsift.diff import collect, compare, render  # noqa: PLC0415
    from firmsift.store.db import connect, migrate  # noqa: PLC0415

    with connect(settings.database_url) as conn:
        migrate(conn)
        base = _find_job(conn, base_ref)
        target = _find_job(conn, target_ref)
        for ref, job in ((base_ref, base), (target_ref, target)):
            if job is None:
                print(f"{ref}: no such job, and no succeeded job for that image", file=sys.stderr)
                return 1
        diff = compare.compare(
            base, target, collect.collect(conn, base.id), collect.collect(conn, target.id)
        )
    text = render.render_markdown(diff)
    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        print(f"wrote {out}")
    else:
        print(text)
    return 0


def main(argv: list[str] | None = None) -> int:  # noqa: PLR0911, PLR0912, PLR0915 - one per command
    parser = argparse.ArgumentParser(prog="firmsift", description=__doc__)
    parser.add_argument("--version", action="version", version=f"firmsift {__version__}")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("migrate", help="apply database migrations")
    api = sub.add_parser("api", help="run the intake API")
    api.add_argument("--host", default="127.0.0.1")
    api.add_argument("--port", type=int, default=8000)
    worker = sub.add_parser("worker", help="run the sandboxed unpack worker")
    worker.add_argument("--once", action="store_true", help="process at most one job, then exit")
    purge = sub.add_parser("purge-job", help="delete a job's extracted-tree volume")
    purge.add_argument("job_id", type=UUID)
    ident = sub.add_parser("identify", help="re-run identification on a finished job")
    ident.add_argument("job_id", type=UUID)
    sbom = sub.add_parser("sbom", help="unpack + identify an image and write its CycloneDX SBOM")
    sbom.add_argument("image", help="a file path, or an image name from the corpus data dir")
    sbom.add_argument(
        "-o", "--out", type=Path, help="default: $FIRMSIFT_DATA/sboms/<sha256>.cdx.json"
    )
    sbom.add_argument("--fresh", action="store_true", help="unpack again even if a job exists")
    nvd = sub.add_parser("nvd-sync", help="mirror the NVD CVE feeds and build a snapshot")
    nvd.add_argument("--years", help="e.g. 2002-2026 or 2019,2020 (default: 2002 to this year)")
    match = sub.add_parser("match", help="re-match a finished job's components to CVEs")
    match.add_argument("job", help="job id, image path, or corpus image name")
    match.add_argument("--snapshot", help="NVD snapshot id (default: the current one)")
    cves = sub.add_parser("cves", help="match, then write the CVE baseline CSV (+ .meta.json)")
    cves.add_argument("job", help="job id, image path, or corpus image name")
    cves.add_argument("--snapshot", help="NVD snapshot id (default: the current one)")
    cves.add_argument("-o", "--out", type=Path, help="default: $FIRMSIFT_DATA/cves/<sha256>.csv")
    analyze = sub.add_parser("analyze", help="binary analysis of a finished job (Ghidra, cached)")
    analyze.add_argument("job", help="job id, image path, or corpus image name")
    analyze.add_argument(
        "--all", action="store_true", help="every ELF file, not only CVE-matched components'"
    )
    binary = sub.add_parser("binary", help="show one file's analysis: imports, exports, calls")
    binary.add_argument("sha256")
    binary.add_argument("--dot", action="store_true", help="print the call graph for Graphviz")
    ref = sub.add_parser("refdata", help="fetch the filter's public reference data")
    ref.add_argument("jobs", nargs="*", help="job ids, image paths or corpus names (default: all)")
    filt = sub.add_parser("filter", help="re-run the reachability filter; write the filtered CSV")
    filt.add_argument("job", help="job id, image path, or corpus image name")
    filt.add_argument(
        "-o", "--out", type=Path, help="default: $FIRMSIFT_DATA/cves/<sha256>.filtered.csv"
    )
    explain = sub.add_parser("explain", help="show the filter's evidence for one CVE of a job")
    explain.add_argument("job", help="job id, image path, or corpus image name")
    explain.add_argument("cve")
    hygiene = sub.add_parser("hygiene", help="re-run the config/hygiene checks on a finished job")
    hygiene.add_argument("job", help="job id, image path, or corpus image name")
    hygiene.add_argument("-o", "--out", type=Path, help="also write the findings as CSV")
    triage = sub.add_parser("triage", help="write grounded triage notes for a job's kept findings")
    triage.add_argument("job", help="job id, image path, or corpus image name")
    triage.add_argument("-o", "--out", type=Path, help="write the report here (else stdout)")
    diff = sub.add_parser("diff", help="release-to-release diff of two jobs' kept findings")
    diff.add_argument("base", help="the older job: id, image path, or corpus image name")
    diff.add_argument("target", help="the newer job: id, image path, or corpus image name")
    diff.add_argument("-o", "--out", type=Path, help="write the diff here (else stdout)")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    settings = Settings()
    match args.command:
        case "migrate":
            return _migrate(settings)
        case "api":
            return _api(settings, args.host, args.port)
        case "worker":
            return _worker(settings, args.once)
        case "purge-job":
            return _purge(settings, args.job_id)
        case "identify":
            return _identify(settings, args.job_id)
        case "sbom":
            return _sbom(settings, args.image, args.out, args.fresh)
        case "nvd-sync":
            return _nvd_sync(settings, args.years)
        case "match":
            return _match(settings, args.job, args.snapshot, None)
        case "cves":
            return _cves(settings, args.job, args.snapshot, args.out)
        case "analyze":
            return _analyze(settings, args.job, "all" if args.all else None)
        case "binary":
            return _binary(settings, args.sha256, args.dot)
        case "refdata":
            return _refdata(settings, args.jobs)
        case "filter":
            return _filter(settings, args.job, args.out)
        case "explain":
            return _explain(settings, args.job, args.cve)
        case "hygiene":
            return _hygiene(settings, args.job, args.out)
        case "triage":
            return _triage(settings, args.job, args.out)
        case "diff":
            return _diff(settings, args.base, args.target, args.out)
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
