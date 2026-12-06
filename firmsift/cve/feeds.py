"""Mirror NVD's yearly CVE feeds and build immutable SQLite snapshots (ADR 0006).

Source: ``https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-<year>.json.gz`` (2002 to the
current year), refreshed daily by NVD. Each feed has a ``.meta`` file giving the size and
SHA-256 of the *uncompressed* JSON.

Rules:
- https to ``nvd.nist.gov`` only, every redirect re-checked (the intake allowlist opener);
- the download is capped at the meta's ``gzSize``, the decompressed stream at its ``size``,
  and the SHA-256 of the decompressed stream must equal the meta's, or the file is
  rejected. Ingest checks the hash again, so a file changed on disk is caught too;
- a year is downloaded again only when its meta SHA-256 changed;
- the snapshot id is the first 16 hex digits of a SHA-256 over the sorted
  ``year:sha256`` list, so the same feed files always give the same id and the same rows;
- feeds are parsed as a stream (``ijson``): one CVE in memory at a time, because the
  current year alone is over 600 MB of JSON.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import logging
import re
import sqlite3
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

import ijson

from firmsift.cve.store import Snapshot, SnapshotInfo, create
from firmsift.intake.fetch import make_opener
from firmsift.intake.store import IntakeError
from firmsift.streams import SizeLimitError, copy_hashing

log = logging.getLogger("firmsift.nvd")

FEED_HOST = "nvd.nist.gov"
FEED_BASE = f"https://{FEED_HOST}/feeds/json/cve/2.0/"
FIRST_YEAR = 2002
META_MAX_BYTES = 4096
DESCRIPTION_MAX = 1000
BATCH = 1000
CHUNK = 1 << 20
_SNAPSHOT_ID = re.compile(r"[0-9a-f]{16}")
# Preference among NVD's metric lists (ADR 0006).
CVSS_ORDER = ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2")

Opener = Callable[[str], IO[bytes]]


class FeedError(Exception):
    """A feed or its meta failed verification, or a snapshot could not be built."""


@dataclass(frozen=True)
class FeedMeta:
    year: int
    last_modified: str
    size: int  # bytes of uncompressed JSON
    gz_size: int
    sha256: str  # of the uncompressed JSON, lower-case


def feed_url(year: int, suffix: str) -> str:
    return f"{FEED_BASE}nvdcve-2.0-{year}.{suffix}"


def parse_meta(year: int, text: str) -> FeedMeta:
    fields: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if sep:
            fields[key.strip()] = value.strip()
    try:
        meta = FeedMeta(
            year=year,
            last_modified=fields["lastModifiedDate"],
            size=int(fields["size"]),
            gz_size=int(fields["gzSize"]),
            sha256=fields["sha256"].lower(),
        )
    except (KeyError, ValueError) as exc:
        raise FeedError(f"{year}: malformed meta ({exc})") from None
    if not re.fullmatch(r"[0-9a-f]{64}", meta.sha256) or meta.size <= 0 or meta.gz_size <= 0:
        raise FeedError(f"{year}: malformed meta values")
    return meta


def default_opener() -> Opener:
    open_url = make_opener(frozenset({FEED_HOST}))

    def opener(url: str) -> IO[bytes]:
        try:
            return open_url(url)
        except IntakeError as exc:
            raise FeedError(exc.message) from None

    return opener


def fetch_meta(year: int, opener: Opener) -> FeedMeta:
    try:
        with opener(feed_url(year, "meta")) as response:
            data = response.read(META_MAX_BYTES + 1)
    except OSError as exc:
        raise FeedError(f"{year}: meta download failed: {exc}") from None
    if len(data) > META_MAX_BYTES:
        raise FeedError(f"{year}: meta larger than {META_MAX_BYTES} bytes")
    return parse_meta(year, data.decode("ascii", "replace"))


class _VerifyingReader:
    """Wraps the decompressed stream: hashes and counts every byte, and enforces the size."""

    def __init__(self, raw: IO[bytes], limit: int) -> None:
        self._raw = raw
        self._limit = limit
        self.sha = hashlib.sha256()
        self.size = 0

    def read(self, n: int = -1) -> bytes:
        data = self._raw.read(CHUNK if n is None or n < 0 else n)
        self.size += len(data)
        if self.size > self._limit:
            raise FeedError(f"decompressed feed exceeds the {self._limit} bytes in its meta")
        self.sha.update(data)
        return data

    def drain(self) -> None:
        while self.read(CHUNK):
            pass

    def check(self, meta: FeedMeta) -> None:
        if self.size != meta.size or self.sha.hexdigest() != meta.sha256:
            raise FeedError(
                f"{meta.year}: decompressed feed does not match its meta "
                f"({self.size} bytes, sha256 {self.sha.hexdigest()[:12]}…)"
            )


def verify_feed(path: Path, meta: FeedMeta) -> None:
    try:
        with gzip.open(path, "rb") as raw:
            reader = _VerifyingReader(raw, meta.size)  # type: ignore[arg-type]
            reader.drain()
    except (OSError, EOFError, gzip.BadGzipFile) as exc:
        raise FeedError(f"{meta.year}: {path.name} is not a valid gzip stream: {exc}") from None
    reader.check(meta)


def gz_path(nvd_dir: Path, year: int) -> Path:
    return nvd_dir / "feeds" / f"nvdcve-2.0-{year}.json.gz"


def _meta_path(nvd_dir: Path, year: int) -> Path:
    return nvd_dir / "feeds" / f"nvdcve-2.0-{year}.meta.json"


def local_meta(nvd_dir: Path, year: int) -> FeedMeta | None:
    path = _meta_path(nvd_dir, year)
    if not path.is_file() or not gz_path(nvd_dir, year).is_file():
        return None
    return FeedMeta(**json.loads(path.read_text(encoding="utf-8")))


def download(meta: FeedMeta, nvd_dir: Path, opener: Opener) -> bool:
    """Make sure the verified feed for ``meta`` is on disk. Return True if it was downloaded."""
    have = local_meta(nvd_dir, meta.year)
    if have is not None and have.sha256 == meta.sha256:
        return False
    dest = gz_path(nvd_dir, meta.year)
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_name(dest.name + ".part")
    try:
        try:
            with opener(feed_url(meta.year, "json.gz")) as response, part.open("wb") as out:
                _, written = copy_hashing(response, out, meta.gz_size)
        except SizeLimitError:
            raise FeedError(f"{meta.year}: download exceeds gzSize {meta.gz_size}") from None
        except OSError as exc:
            raise FeedError(f"{meta.year}: download failed: {exc}") from None
        if written != meta.gz_size:
            raise FeedError(f"{meta.year}: got {written} bytes, meta says {meta.gz_size}")
        verify_feed(part, meta)
        part.replace(dest)
    finally:
        part.unlink(missing_ok=True)
    _meta_path(nvd_dir, meta.year).write_text(json.dumps(asdict(meta)) + "\n", encoding="utf-8")
    return True


def snapshot_id(metas: Iterable[FeedMeta]) -> str:
    listing = "\n".join(f"{m.year}:{m.sha256}" for m in sorted(metas, key=lambda m: m.year))
    return hashlib.sha256(listing.encode()).hexdigest()[:16]


def snapshot_path(nvd_dir: Path, snap_id: str) -> Path:
    if not _SNAPSHOT_ID.fullmatch(snap_id):
        raise FeedError(f"invalid snapshot id {snap_id!r}")
    return nvd_dir / f"snapshot-{snap_id}.sqlite"


# --- turning one CVE into rows --------------------------------------------------------------


def split_cpe(cpe: str) -> list[str]:
    """Split a CPE 2.3 formatted string on unescaped colons (fields stay escaped)."""
    fields, current, escaped = [], [], False
    for ch in cpe:
        if escaped:
            current.append(ch)
            escaped = False
        elif ch == "\\":
            current.append(ch)
            escaped = True
        elif ch == ":":
            fields.append("".join(current))
            current = []
        else:
            current.append(ch)
    fields.append("".join(current))
    return fields


def vulnerable_products(configurations: list[dict[str, Any]]) -> set[tuple[str, str, str]]:
    """(part, vendor, product) of every ``vulnerable: true`` CPE match, lower-case."""
    found = set()
    for config in configurations:
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                if not match.get("vulnerable"):
                    continue
                f = split_cpe(str(match.get("criteria", "")))
                if len(f) == 13 and f[0] == "cpe" and f[1] == "2.3":
                    found.add((f[2].lower(), f[3].lower(), f[4].lower()))
    return found


def pick_cvss(metrics: dict[str, Any]) -> tuple[Any, ...]:
    """(score, severity, vector, version, source, type): NVD's Primary first, then the CNA's."""
    for wanted in ("Primary", "Secondary"):
        for key in CVSS_ORDER:
            for metric in metrics.get(key, []):
                if metric.get("type") != wanted:
                    continue
                data = metric.get("cvssData", {})
                severity = data.get("baseSeverity") or metric.get("baseSeverity")
                return (
                    data.get("baseScore"),
                    severity,
                    data.get("vectorString"),
                    data.get("version"),
                    metric.get("source"),
                    wanted,
                )
    return (None, None, None, None, None, None)


def _english(items: list[dict[str, Any]]) -> str | None:
    for item in items:
        if item.get("lang") == "en":
            return str(item.get("value", ""))
    return None


def cve_row(cve: dict[str, Any]) -> tuple[Any, ...]:
    description = _english(cve.get("descriptions", []))
    cwes = sorted(
        {
            str(d.get("value"))
            for w in cve.get("weaknesses", [])
            for d in w.get("description", [])
            if d.get("lang") == "en"
        }
    )
    return (
        cve["id"],
        cve.get("published"),
        cve.get("lastModified"),
        cve.get("vulnStatus"),
        None if description is None else description[:DESCRIPTION_MAX],
        json.dumps(cwes),
        *pick_cvss(cve.get("metrics", {})),
        json.dumps(cve.get("configurations", []), separators=(",", ":"), sort_keys=True),
    )


def ingest(db: sqlite3.Connection, path: Path, meta: FeedMeta, counts: Counter[str]) -> None:
    """Stream one verified feed file into ``db``; the hash is checked again on the way."""
    cve_rows: list[tuple[Any, ...]] = []
    product_rows: list[tuple[str, str, str, str]] = []

    def flush() -> None:
        db.executemany("INSERT INTO cve VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", cve_rows)
        db.executemany("INSERT OR IGNORE INTO product_cve VALUES (?, ?, ?, ?)", product_rows)
        cve_rows.clear()
        product_rows.clear()

    try:
        with gzip.open(path, "rb") as raw:
            reader = _VerifyingReader(raw, meta.size)  # type: ignore[arg-type]
            for item in ijson.items(reader, "vulnerabilities.item", use_float=True):
                cve = item["cve"]
                status = str(cve.get("vulnStatus"))
                counts[f"status:{status}"] += 1
                if status == "Rejected":
                    counts["rejected"] += 1
                    continue
                configurations = cve.get("configurations") or []
                counts["cves"] += 1
                if not configurations:
                    counts["no_configurations"] += 1
                cve_rows.append(cve_row(cve))
                for part, vendor, product in vulnerable_products(configurations):
                    product_rows.append((part, vendor, product, cve["id"]))
                if len(cve_rows) >= BATCH:
                    flush()
            flush()
            reader.drain()
    except (OSError, EOFError, gzip.BadGzipFile, ijson.JSONError) as exc:
        raise FeedError(f"{meta.year}: cannot parse {path.name}: {exc}") from None
    except (KeyError, TypeError) as exc:
        raise FeedError(f"{meta.year}: unexpected feed structure: {exc!r}") from None
    reader.check(meta)


def build_snapshot(nvd_dir: Path, metas: list[FeedMeta]) -> SnapshotInfo:
    """Build the snapshot for these (already downloaded) feeds, unless it exists."""
    final = snapshot_path(nvd_dir, snapshot_id(metas))
    if final.is_file():
        with Snapshot(final) as snap:
            return snap.info
    part = final.with_name(final.name + ".part")
    part.unlink(missing_ok=True)
    counts: Counter[str] = Counter()
    db = create(part)
    try:
        for meta in sorted(metas, key=lambda m: m.year):
            log.info("ingesting %s", meta.year)
            ingest(db, gz_path(nvd_dir, meta.year), meta, counts)
        counts["product_rows"] = db.execute("SELECT count(*) FROM product_cve").fetchone()[0]
        db.execute(
            "INSERT INTO snapshot VALUES (?, ?, ?, ?)",
            (
                snapshot_id(metas),
                datetime.now(UTC).isoformat(timespec="seconds"),
                json.dumps([asdict(m) for m in sorted(metas, key=lambda m: m.year)]),
                json.dumps(dict(sorted(counts.items()))),
            ),
        )
        db.commit()
        db.close()
        part.chmod(0o444)
        part.replace(final)
    finally:
        db.close()
        part.unlink(missing_ok=True)
    with Snapshot(final) as snap:
        return snap.info


def set_current(nvd_dir: Path, snap_id: str) -> None:
    snapshot_path(nvd_dir, snap_id)  # validates the id
    tmp = nvd_dir / "current.tmp"
    tmp.write_text(snap_id + "\n", encoding="utf-8")
    tmp.replace(nvd_dir / "current")


def current_snapshot(nvd_dir: Path) -> Path | None:
    """The active snapshot file, or None if ``make nvd-sync`` has not been run."""
    pointer = nvd_dir / "current"
    if not pointer.is_file():
        return None
    path = snapshot_path(nvd_dir, pointer.read_text(encoding="utf-8").strip())
    return path if path.is_file() else None


def resolve_snapshot(nvd_dir: Path, snap_id: str | None) -> Path | None:
    """A named snapshot (must exist) or the current one."""
    if snap_id is None:
        return current_snapshot(nvd_dir)
    path = snapshot_path(nvd_dir, snap_id)
    if not path.is_file():
        raise FeedError(f"snapshot {snap_id} not found in {nvd_dir}")
    return path


def sync(
    nvd_dir: Path,
    *,
    years: Iterable[int] | None = None,
    opener: Opener | None = None,
) -> SnapshotInfo:
    """Fetch metas, download changed feeds, build (or reuse) the snapshot, make it current."""
    open_url = opener or default_opener()
    wanted = (
        list(years) if years is not None else list(range(FIRST_YEAR, datetime.now(UTC).year + 1))
    )
    nvd_dir.mkdir(parents=True, exist_ok=True)
    metas = [fetch_meta(year, open_url) for year in wanted]
    for meta in metas:
        if download(meta, nvd_dir, open_url):
            log.info("downloaded %s (%d bytes gz)", meta.year, meta.gz_size)
    info = build_snapshot(nvd_dir, metas)
    set_current(nvd_dir, info.id)
    return info
