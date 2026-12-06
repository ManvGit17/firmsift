"""The NVD snapshot: one immutable SQLite file per set of feed files (ADR 0006).

A snapshot is written once by :mod:`firmsift.cve.feeds` and then only ever opened
read-only, so a match run against snapshot ``<id>`` always sees the same data.

Tables:
- ``snapshot``: one row, the id, when it was built, and the feed files it came from;
- ``cve``: one row per non-rejected CVE, with its configurations as compact JSON;
- ``product_cve``: (part, vendor, product) -> CVE, from the *vulnerable* CPE matches only.
  It is the candidate index: a component can only match a CVE that names its product.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE snapshot (
    id       TEXT PRIMARY KEY,
    created  TEXT NOT NULL,
    feeds    TEXT NOT NULL,  -- JSON list of {year, sha256, size, last_modified}
    counts   TEXT NOT NULL   -- JSON object
);
CREATE TABLE cve (
    id             TEXT PRIMARY KEY,
    published      TEXT,
    last_modified  TEXT,
    vuln_status    TEXT,
    description    TEXT,
    cwes           TEXT NOT NULL,  -- JSON list
    cvss_score     REAL,
    cvss_severity  TEXT,
    cvss_vector    TEXT,
    cvss_version   TEXT,
    cvss_source    TEXT,
    cvss_type      TEXT,
    configurations TEXT NOT NULL   -- JSON list, NVD's own structure
);
CREATE TABLE product_cve (
    part    TEXT NOT NULL,
    vendor  TEXT NOT NULL,
    product TEXT NOT NULL,
    cve_id  TEXT NOT NULL,
    PRIMARY KEY (vendor, product, part, cve_id)
) WITHOUT ROWID;
"""


@dataclass(frozen=True)
class CveRecord:
    id: str
    published: str | None
    vuln_status: str | None
    description: str | None
    cwes: list[str]
    cvss_score: float | None
    cvss_severity: str | None
    cvss_vector: str | None
    cvss_version: str | None
    cvss_source: str | None
    cvss_type: str | None  # "Primary" (NVD's own) or "Secondary" (the CNA's)
    configurations: list[dict[str, Any]]


@dataclass(frozen=True)
class SnapshotInfo:
    id: str
    path: Path
    created: str
    feeds: list[dict[str, Any]]
    counts: dict[str, int]


def create(path: Path) -> sqlite3.Connection:
    """A new, empty snapshot database at ``path`` (which must not exist)."""
    if path.exists():
        raise FileExistsError(path)
    db = sqlite3.connect(path)
    db.executescript("PRAGMA journal_mode = OFF; PRAGMA synchronous = OFF;" + SCHEMA)
    return db


class Snapshot:
    """Read-only access to one snapshot file."""

    def __init__(self, path: Path) -> None:
        self.path = path
        # immutable=1: SQLite takes no locks and never writes; the file must not change.
        self._db = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro&immutable=1", uri=True)
        self._db.row_factory = sqlite3.Row
        row = self._db.execute("SELECT id, created, feeds, counts FROM snapshot").fetchone()
        if row is None:
            raise ValueError(f"{path}: not a complete snapshot")
        self.info = SnapshotInfo(
            id=row["id"],
            path=path,
            created=row["created"],
            feeds=json.loads(row["feeds"]),
            counts=json.loads(row["counts"]),
        )

    def __enter__(self) -> Snapshot:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        self._db.close()

    def candidates(self, part: str, vendor: str, product: str) -> list[str]:
        """CVE ids whose vulnerable CPE matches name this product, sorted."""
        rows = self._db.execute(
            "SELECT cve_id FROM product_cve WHERE vendor = ? AND product = ? AND part = ?"
            " ORDER BY cve_id",
            (vendor, product, part),
        )
        return [r[0] for r in rows]

    def cves(self, ids: list[str]) -> Iterator[CveRecord]:
        """The records for ``ids``, in id order."""
        ordered = sorted(set(ids))
        for start in range(0, len(ordered), 500):
            chunk = ordered[start : start + 500]
            marks = ",".join("?" * len(chunk))
            rows = self._db.execute(
                f"SELECT * FROM cve WHERE id IN ({marks}) ORDER BY id",  # noqa: S608 - only '?'
                chunk,
            )
            for r in rows:
                yield CveRecord(
                    id=r["id"],
                    published=r["published"],
                    vuln_status=r["vuln_status"],
                    description=r["description"],
                    cwes=json.loads(r["cwes"]),
                    cvss_score=r["cvss_score"],
                    cvss_severity=r["cvss_severity"],
                    cvss_vector=r["cvss_vector"],
                    cvss_version=r["cvss_version"],
                    cvss_source=r["cvss_source"],
                    cvss_type=r["cvss_type"],
                    configurations=json.loads(r["configurations"]),
                )
