"""NVD feed sync, verification and snapshots (firmsift/cve/feeds.py). No network."""

from __future__ import annotations

import gzip
import json
import sqlite3
from pathlib import Path

import pytest
from nvdfix import FakeNvd, config, cpe_match, cve, feed_bytes, meta_for, meta_text, node

from firmsift.cve.feeds import (
    FeedError,
    FeedMeta,
    current_snapshot,
    default_opener,
    feed_url,
    gz_path,
    parse_meta,
    pick_cvss,
    resolve_snapshot,
    snapshot_id,
    sync,
)
from firmsift.cve.store import Snapshot

BUSYBOX = "cpe:2.3:a:busybox:busybox:*:*:*:*:*:*:*:*"
ROUTER = "cpe:2.3:h:tp-link:archer_c7:2.0:*:*:*:*:*:*:*"


def feeds() -> dict[int, list[dict[str, object]]]:
    return {
        2021: [
            cve(
                "CVE-2021-42373",
                config(
                    node(cpe_match(BUSYBOX, versionEndExcluding="1.34.0")),
                    node(cpe_match(ROUTER, vulnerable=False)),
                    op="AND",
                ),
            ),
            cve("CVE-2021-0002", status="Rejected"),
            cve("CVE-2021-0003", status="Awaiting Analysis"),
        ],
        2022: [cve("CVE-2022-0001", config(node(cpe_match(BUSYBOX))))],
    }


def test_parse_meta() -> None:
    meta = parse_meta(
        2002,
        "lastModifiedDate:2026-11-12T03:02:59-05:00\r\nsize:27134878\r\nzipSize:2193121\r\n"
        "gzSize:2192985\r\nsha256:D7BB6863C179CC05F52639FFD008CAA533BEC69753800CEB7577A3A05F39BB3B\r\n",
    )
    assert meta == FeedMeta(
        2002,
        "2026-11-12T03:02:59-05:00",
        27134878,
        2192985,
        "d7bb6863c179cc05f52639ffd008caa533bec69753800ceb7577a3a05f39bb3b",
    )
    with pytest.raises(FeedError):
        parse_meta(2002, "size:1\r\n")
    with pytest.raises(FeedError):
        parse_meta(2002, "lastModifiedDate:x\nsize:1\ngzSize:1\nsha256:abc\n")


def test_sync_builds_and_reuses(tmp_path: Path) -> None:
    nvd = FakeNvd(feeds())
    info = sync(tmp_path, years=[2021, 2022], opener=nvd)
    assert current_snapshot(tmp_path) == info.path
    assert info.path.stat().st_mode & 0o777 == 0o444
    assert info.counts["cves"] == 3
    assert info.counts["rejected"] == 1
    assert info.counts["no_configurations"] == 1
    assert info.counts["product_rows"] == 2  # busybox only: the router is not vulnerable
    assert [f["year"] for f in info.feeds] == [2021, 2022]
    with Snapshot(info.path) as snap:
        assert snap.candidates("a", "busybox", "busybox") == ["CVE-2021-42373", "CVE-2022-0001"]
        assert snap.candidates("h", "tp-link", "archer_c7") == []
        (record,) = snap.cves(["CVE-2021-42373"])
        assert record.cvss_score == 7.5
        assert record.cvss_type == "Primary"
        assert record.cwes == ["CWE-787"]
        assert record.configurations[0]["operator"] == "AND"

    # Unchanged feeds: only metas are fetched, the same snapshot is reused.
    nvd.requests.clear()
    again = sync(tmp_path, years=[2021, 2022], opener=nvd)
    assert again.id == info.id
    assert all(url.endswith(".meta") for url in nvd.requests)

    # One year changes: only that year is downloaded, and a new snapshot is built.
    nvd.set_year(2022, [*feeds()[2022], cve("CVE-2022-0002", config(node(cpe_match(BUSYBOX))))])
    nvd.requests.clear()
    newer = sync(tmp_path, years=[2021, 2022], opener=nvd)
    assert newer.id != info.id
    assert [u for u in nvd.requests if u.endswith(".json.gz")] == [feed_url(2022, "json.gz")]
    assert current_snapshot(tmp_path) == newer.path
    assert info.path.is_file()  # old snapshots stay; a baseline can pin them
    assert resolve_snapshot(tmp_path, info.id) == info.path


def test_snapshot_id_is_order_independent() -> None:
    a = FeedMeta(2021, "x", 1, 1, "a" * 64)
    b = FeedMeta(2022, "y", 2, 2, "b" * 64)
    assert snapshot_id([a, b]) == snapshot_id([b, a])
    assert snapshot_id([a, b]) != snapshot_id([a])
    assert len(snapshot_id([a])) == 16


def _assert_rejected(tmp_path: Path, nvd: FakeNvd, match: str) -> None:
    with pytest.raises(FeedError, match=match):
        sync(tmp_path, years=[2021], opener=nvd)
    assert not gz_path(tmp_path, 2021).exists()
    assert not list(tmp_path.glob("**/*.part"))
    assert current_snapshot(tmp_path) is None


def test_hash_mismatch_is_rejected(tmp_path: Path) -> None:
    nvd = FakeNvd({2021: feeds()[2021]})
    raw = feed_bytes(feeds()[2021])
    gz = gzip.compress(raw, mtime=0)
    lying = meta_for(2021, raw, gz)
    lying = FeedMeta(2021, lying.last_modified, lying.size, lying.gz_size, "0" * 64)
    nvd.files[feed_url(2021, "meta")] = meta_text(lying).encode()
    _assert_rejected(tmp_path, nvd, "does not match its meta")


def test_oversized_download_is_rejected(tmp_path: Path) -> None:
    nvd = FakeNvd({2021: feeds()[2021]})
    nvd.files[feed_url(2021, "json.gz")] += b"\0" * 10
    _assert_rejected(tmp_path, nvd, "exceeds gzSize")


def test_truncated_gzip_is_rejected(tmp_path: Path) -> None:
    nvd = FakeNvd({2021: feeds()[2021]})
    raw = feed_bytes(feeds()[2021])
    gz = gzip.compress(raw, mtime=0)
    cut = gz[: len(gz) // 2]
    meta = meta_for(2021, raw, gz)
    nvd.files[feed_url(2021, "json.gz")] = cut
    nvd.files[feed_url(2021, "meta")] = meta_text(
        FeedMeta(2021, meta.last_modified, meta.size, len(cut), meta.sha256)
    ).encode()
    _assert_rejected(tmp_path, nvd, "gzip|does not match")


def test_file_changed_on_disk_is_caught_at_ingest(tmp_path: Path) -> None:
    nvd = FakeNvd({2021: feeds()[2021]})
    first = sync(tmp_path, years=[2021], opener=nvd)
    first.path.chmod(0o644)
    first.path.unlink()  # force a rebuild from the files on disk
    tampered = feed_bytes([cve("CVE-2021-9999", config(node(cpe_match(BUSYBOX))))])
    gz_path(tmp_path, 2021).write_bytes(gzip.compress(tampered, mtime=0))
    with pytest.raises(FeedError, match="does not match its meta"):
        sync(tmp_path, years=[2021], opener=nvd)
    assert not list(tmp_path.glob("snapshot-*"))


def test_missing_year_fails(tmp_path: Path) -> None:
    with pytest.raises(FeedError, match="meta download failed"):
        sync(tmp_path, years=[2021], opener=FakeNvd({}))


def test_default_opener_only_talks_to_nvd() -> None:
    open_url = default_opener()
    with pytest.raises(FeedError, match="allowlist"):
        open_url("https://example.com/feeds/json/cve/2.0/nvdcve-2.0-2021.meta")
    with pytest.raises(FeedError, match="https"):
        open_url("http://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2021.meta")


def test_cvss_preference() -> None:
    def metric(version: str, kind: str, score: float) -> dict[str, object]:
        return {"source": "s", "type": kind, "cvssData": {"version": version, "baseScore": score}}

    metrics = {
        "cvssMetricV2": [metric("2.0", "Primary", 5.0)],
        "cvssMetricV31": [metric("3.1", "Secondary", 9.8)],
        "cvssMetricV40": [metric("4.0", "Primary", 8.7)],
    }
    assert pick_cvss(metrics)[0] == 8.7  # NVD's own (Primary) first, v4.0 before v2
    assert pick_cvss({"cvssMetricV31": [metric("3.1", "Secondary", 9.8)]})[0] == 9.8
    assert pick_cvss({})[0] is None


def test_snapshot_is_read_only(tmp_path: Path) -> None:
    info = sync(tmp_path, years=[2021], opener=FakeNvd({2021: feeds()[2021]}))
    snap = Snapshot(info.path)
    with pytest.raises(sqlite3.OperationalError):
        snap._db.execute("DELETE FROM cve")
    snap.close()
    assert (
        json.loads((tmp_path / "feeds" / "nvdcve-2.0-2021.meta.json").read_text())["year"] == 2021
    )
