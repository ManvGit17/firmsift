"""Image store and URL fetching (no network: openers are stubbed)."""

from __future__ import annotations

import hashlib
import io
import urllib.request
from http.client import HTTPMessage
from pathlib import Path
from typing import IO

import pytest

from firmsift.intake.fetch import _AllowlistRedirects, fetch_url, validate_url
from firmsift.intake.store import IntakeError, put_stream, store_path

HOSTS = frozenset({"downloads.openwrt.org"})
DATA = b"\x27\x05\x19\x56" + b"pretend firmware" * 64
SHA = hashlib.sha256(DATA).hexdigest()


def test_put_stream_stores_read_only_by_hash(tmp_path: Path) -> None:
    stored = put_stream(io.BytesIO(DATA), tmp_path, max_bytes=1 << 20)
    assert stored.sha256 == SHA
    assert stored.size == len(DATA)
    assert stored.path == store_path(tmp_path, SHA)
    assert stored.path.read_bytes() == DATA
    assert stored.path.stat().st_mode & 0o222 == 0
    again = put_stream(io.BytesIO(DATA), tmp_path, max_bytes=1 << 20)
    assert again.path == stored.path
    assert sorted(p.name for p in tmp_path.iterdir()) == [SHA]  # no temp files left


@pytest.mark.parametrize(
    ("data", "max_bytes", "expected", "status"),
    [
        (b"", 100, None, 400),
        (DATA, 10, None, 413),
        (DATA, 1 << 20, "0" * 64, 422),
    ],
)
def test_put_stream_rejects(
    tmp_path: Path, data: bytes, max_bytes: int, expected: str | None, status: int
) -> None:
    with pytest.raises(IntakeError) as exc:
        put_stream(io.BytesIO(data), tmp_path, max_bytes=max_bytes, expected_sha256=expected)
    assert exc.value.status == status
    assert list(tmp_path.iterdir()) == []


def test_store_path_rejects_non_hash(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="SHA-256"):
        store_path(tmp_path, "../../etc/passwd")


@pytest.mark.parametrize(
    "url",
    [
        "http://downloads.openwrt.org/x.bin",
        "https://evil.example/x.bin",
        "https://downloads.openwrt.org.evil.example/x.bin",
        "https://user:pw@downloads.openwrt.org/x.bin",
        "https://downloads.openwrt.org:8443/x.bin",
        "file:///etc/passwd",
        "https://169.254.169.254/latest/meta-data",
        "https://[::1/x",
    ],
)
def test_validate_url_rejects(url: str) -> None:
    with pytest.raises(IntakeError) as exc:
        validate_url(url, HOSTS)
    assert exc.value.status == 400


def test_validate_url_accepts_allowlisted_https() -> None:
    url = "https://DOWNLOADS.openwrt.org/releases/x.bin"
    assert validate_url(url, HOSTS) == url


def test_redirects_off_the_allowlist_are_refused() -> None:
    handler = _AllowlistRedirects(HOSTS)
    req = urllib.request.Request("https://downloads.openwrt.org/a.bin")
    with pytest.raises(IntakeError):
        handler.redirect_request(
            req, io.BytesIO(), 302, "Found", HTTPMessage(), "http://127.0.0.1:5432/"
        )
    ok = handler.redirect_request(
        req, io.BytesIO(), 302, "Found", HTTPMessage(), "https://downloads.openwrt.org/b.bin"
    )
    assert ok is not None


def test_fetch_url_verifies_hash(tmp_path: Path) -> None:
    def opener(url: str) -> IO[bytes]:
        return io.BytesIO(DATA)

    url = "https://downloads.openwrt.org/x.bin"
    stored = fetch_url(
        url, SHA, store_dir=tmp_path, max_bytes=1 << 20, allowed_hosts=HOSTS, opener=opener
    )
    assert stored.sha256 == SHA
    with pytest.raises(IntakeError) as exc:
        fetch_url(
            url, "1" * 64, store_dir=tmp_path, max_bytes=1 << 20, allowed_hosts=HOSTS, opener=opener
        )
    assert exc.value.status == 422


def test_fetch_url_maps_network_errors(tmp_path: Path) -> None:
    def opener(url: str) -> IO[bytes]:
        raise OSError("connection refused")

    with pytest.raises(IntakeError) as exc:
        fetch_url(
            "https://downloads.openwrt.org/x.bin",
            SHA,
            store_dir=tmp_path,
            max_bytes=1 << 20,
            allowed_hosts=HOSTS,
            opener=opener,
        )
    assert exc.value.status == 502
