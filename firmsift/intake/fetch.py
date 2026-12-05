"""Fetch a firmware image by URL for a job, safely.

A URL submitted to the API makes this host send a request, so it is a server-side request
forgery (SSRF) surface. Rules (ADR 0004):
- https only, default port, no credentials in the URL;
- the host must be on ``FIRMSIFT_URL_HOSTS`` (default ``downloads.openwrt.org``), and so
  must every redirect target;
- the download is capped at the size limit and must match the submitted SHA-256.
"""

from __future__ import annotations

import urllib.request
from collections.abc import Callable
from http.client import HTTPMessage
from pathlib import Path
from typing import IO
from urllib.parse import urlsplit

from firmsift.intake.store import IntakeError, StoredImage, put_stream

Opener = Callable[[str], IO[bytes]]
TIMEOUT_S = 60


def validate_url(url: str, allowed_hosts: frozenset[str]) -> str:
    """Return ``url`` if it may be fetched, else raise :class:`IntakeError` (400)."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise IntakeError(400, f"invalid URL: {exc}") from None
    if parts.scheme != "https":
        raise IntakeError(400, "only https URLs are accepted")
    if parts.username or parts.password:
        raise IntakeError(400, "credentials in the URL are not accepted")
    if port not in (None, 443):
        raise IntakeError(400, "only the default https port is accepted")
    host = (parts.hostname or "").lower()
    if host not in allowed_hosts:
        raise IntakeError(400, f"host {host!r} is not on the allowlist (FIRMSIFT_URL_HOSTS)")
    return url


class _AllowlistRedirects(urllib.request.HTTPRedirectHandler):
    def __init__(self, allowed_hosts: frozenset[str]) -> None:
        self.allowed_hosts = allowed_hosts

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        validate_url(newurl, self.allowed_hosts)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def make_opener(allowed_hosts: frozenset[str]) -> Opener:
    opener = urllib.request.build_opener(_AllowlistRedirects(allowed_hosts))

    def open_url(url: str) -> IO[bytes]:
        validate_url(url, allowed_hosts)
        response: IO[bytes] = opener.open(url, timeout=TIMEOUT_S)
        return response

    return open_url


def fetch_url(
    url: str,
    expected_sha256: str,
    *,
    store_dir: Path,
    max_bytes: int,
    allowed_hosts: frozenset[str],
    opener: Opener | None = None,
) -> StoredImage:
    validate_url(url, allowed_hosts)
    open_url = opener or make_opener(allowed_hosts)
    try:
        with open_url(url) as response:
            return put_stream(response, store_dir, max_bytes, expected_sha256)
    except IntakeError:
        raise
    except OSError as exc:  # URLError, HTTPError, timeouts are all OSError
        raise IntakeError(502, f"download failed: {exc}") from None
