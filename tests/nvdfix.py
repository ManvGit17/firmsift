"""Synthetic NVD data for tests: CVE records in NVD's JSON 2.0 shape, feeds and snapshots.

Nothing here touches the network or the real mirror.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
from dataclasses import asdict
from pathlib import Path
from typing import IO, Any

from firmsift.cve.feeds import FeedMeta, build_snapshot, feed_url, gz_path, set_current
from firmsift.cve.store import SnapshotInfo


def cpe_match(criteria: str, *, vulnerable: bool = True, **bounds: str) -> dict[str, Any]:
    return {"vulnerable": vulnerable, "criteria": criteria, "matchCriteriaId": "X", **bounds}


def node(*matches: dict[str, Any], op: str = "OR", negate: bool = False) -> dict[str, Any]:
    return {"operator": op, "negate": negate, "cpeMatch": list(matches)}


def config(*nodes: dict[str, Any], op: str | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"nodes": list(nodes)}
    if op is not None:
        out["operator"] = op
    return out


def cve(
    cve_id: str,
    *configs: dict[str, Any],
    status: str = "Analyzed",
    score: float = 7.5,
    severity: str = "HIGH",
) -> dict[str, Any]:
    return {
        "id": cve_id,
        "sourceIdentifier": "test",
        "published": "2021-01-19T17:15:00.000",
        "lastModified": "2021-02-01T00:00:00.000",
        "vulnStatus": status,
        "descriptions": [{"lang": "en", "value": f"synthetic {cve_id}"}],
        "metrics": {
            "cvssMetricV31": [
                {
                    "source": "nvd@nist.gov",
                    "type": "Primary",
                    "cvssData": {
                        "version": "3.1",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                        "baseScore": score,
                        "baseSeverity": severity,
                    },
                }
            ]
        },
        "weaknesses": [
            {
                "source": "nvd@nist.gov",
                "type": "Primary",
                "description": [{"lang": "en", "value": "CWE-787"}],
            }
        ],
        "configurations": list(configs),
    }


def feed_bytes(cves: list[dict[str, Any]]) -> bytes:
    doc = {
        "resultsPerPage": len(cves),
        "startIndex": 0,
        "totalResults": len(cves),
        "format": "NVD_CVE",
        "version": "2.0",
        "timestamp": "2026-12-06T00:00:00.000",
        "vulnerabilities": [{"cve": c} for c in cves],
    }
    return json.dumps(doc).encode()


def meta_for(year: int, raw: bytes, gz: bytes) -> FeedMeta:
    return FeedMeta(
        year=year,
        last_modified="2026-12-06T03:00:00-05:00",
        size=len(raw),
        gz_size=len(gz),
        sha256=hashlib.sha256(raw).hexdigest(),
    )


def meta_text(meta: FeedMeta) -> str:
    return (
        f"lastModifiedDate:{meta.last_modified}\r\nsize:{meta.size}\r\n"
        f"zipSize:{meta.gz_size}\r\ngzSize:{meta.gz_size}\r\nsha256:{meta.sha256.upper()}\r\n"
    )


def write_feed(nvd_dir: Path, year: int, cves: list[dict[str, Any]]) -> FeedMeta:
    """Put a verified-looking feed on disk, as a sync would leave it."""
    raw = feed_bytes(cves)
    gz = gzip.compress(raw, mtime=0)
    meta = meta_for(year, raw, gz)
    path = gz_path(nvd_dir, year)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(gz)
    path.with_name(f"nvdcve-2.0-{year}.meta.json").write_text(json.dumps(asdict(meta)))
    return meta


def make_snapshot(nvd_dir: Path, feeds: dict[int, list[dict[str, Any]]]) -> SnapshotInfo:
    """Build a snapshot from synthetic feeds and make it current."""
    metas = [write_feed(nvd_dir, year, cves) for year, cves in sorted(feeds.items())]
    info = build_snapshot(nvd_dir, metas)
    set_current(nvd_dir, info.id)
    return info


class FakeNvd:
    """An opener serving synthetic feeds by URL, recording what was requested."""

    def __init__(self, feeds: dict[int, list[dict[str, Any]]]) -> None:
        self.files: dict[str, bytes] = {}
        self.requests: list[str] = []
        for year, cves in feeds.items():
            self.set_year(year, cves)

    def set_year(self, year: int, cves: list[dict[str, Any]]) -> None:
        raw = feed_bytes(cves)
        gz = gzip.compress(raw, mtime=0)
        self.files[feed_url(year, "json.gz")] = gz
        self.files[feed_url(year, "meta")] = meta_text(meta_for(year, raw, gz)).encode()

    def __call__(self, url: str) -> IO[bytes]:
        self.requests.append(url)
        if url not in self.files:
            raise OSError(f"404 {url}")
        return io.BytesIO(self.files[url])
