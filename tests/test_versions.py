"""OpenWrt version parsing: every shape seen on the 19.07.10 and 24.10.8 images."""

from __future__ import annotations

import pytest

from firmsift.identify.versions import (
    parse_banner,
    parse_kernel,
    parse_kmod,
    parse_version,
    strip_release,
)
from firmsift.schemas import VersionKind as K


@pytest.mark.parametrize(
    ("raw", "upstream", "kind", "release"),
    [
        ("2.80-16.3", "2.80", K.RELEASE, "16.3"),
        ("2019.78-2", "2019.78", K.RELEASE, "2"),
        ("1.30.1-6", "1.30.1", K.RELEASE, "6"),
        ("0.12.1-3.1", "0.12.1", K.RELEASE, "3.1"),
        ("2018.03-3.1", "2018.03", K.RELEASE, "3.1"),
        ("1.36.1-r3", "1.36.1", K.RELEASE, "r3"),
        ("2.93-r1", "2.93", K.RELEASE, "r1"),
        ("1.1.1d-1", "1.1.1d", K.RELEASE, "1"),
        ("24", "24", K.RELEASE, None),
        ("20201107", "20201107", K.RELEASE, None),
        ("2019-08-08-ca8c2bd2-8", None, K.SNAPSHOT, "8"),
        ("2024.09.15~5ace39b0-r3", None, K.SNAPSHOT, "r3"),
        ("2025.08.24~edeb4d6d", None, K.SNAPSHOT, None),
        ("git-22.099.58928-786ebc9-1", None, K.SNAPSHOT, "1"),
        ("26.205.85413~cac97ed", None, K.SNAPSHOT, None),
        ("1674~443ec4032a", None, K.SNAPSHOT, None),
        ("2.4.7.git-2019-05-25-3", "2.4.7", K.BASE_SNAPSHOT, "3"),
        ("204.4-r11427-9ce6aa9d8d", None, K.OTHER, None),
        ("", None, K.UNKNOWN, None),
    ],
)
def test_parse_version(raw: str, upstream: str | None, kind: K, release: str | None) -> None:
    parsed = parse_version(raw)
    assert (parsed.upstream, parsed.kind, parsed.release) == (upstream, kind, release)


def test_snapshot_details() -> None:
    old = parse_version("2019-08-08-ca8c2bd2-8")
    new = parse_version("2024.09.15~5ace39b0-r3")
    assert (old.snapshot_date, old.commit) == ("2019-08-08", "ca8c2bd2")
    assert (new.snapshot_date, new.commit) == ("2024-09-15", "5ace39b0")
    assert parse_version("2.4.7.git-2019-05-25-3").snapshot_date == "2019-05-25"


def test_strip_release_keeps_dates() -> None:
    assert strip_release("2019-06") == ("2019-06", None)


@pytest.mark.parametrize(
    ("raw", "kernel"),
    [
        ("4.14.275-1-01989c4ef7456a1c0fa2af78df407bef", "4.14.275"),
        ("6.6.144~70248021204b78344d5fb62a0e7f5bea-r1", "6.6.144"),
        ("4.14.275-1", "4.14.275"),
        ("5.10", "5.10"),
    ],
)
def test_parse_kernel(raw: str, kernel: str) -> None:
    assert parse_kernel(raw).upstream == kernel


@pytest.mark.parametrize(
    ("raw", "kernel", "upstream", "kind"),
    [
        ("4.14.275+4.19.237-1-1", "4.14.275", "4.19.237", K.RELEASE),
        ("6.6.144.6.12.96-r1", "6.6.144", "6.12.96", K.RELEASE),
        ("6.6.144.2024.07.30~ac71b14d-r2", "6.6.144", None, K.SNAPSHOT),
        ("4.14.275+2021-06-03-b44cd7b2-1", "4.14.275", None, K.SNAPSHOT),
        ("4.14.275-3", "4.14.275", None, K.UNKNOWN),
        ("6.6.144-r1", "6.6.144", None, K.UNKNOWN),
        ("6.6.144", "6.6.144", None, K.UNKNOWN),
        ("1.2.3-1", None, "1.2.3", K.RELEASE),
    ],
)
def test_parse_kmod(raw: str, kernel: str | None, upstream: str | None, kind: K) -> None:
    parsed = parse_kmod(raw, kernel)
    assert (parsed.upstream, parsed.kind) == (upstream, kind)


@pytest.mark.parametrize(
    ("raw", "upstream", "kind"),
    [("1.30.1", "1.30.1", K.RELEASE), ("2.12-devel", "2.12-devel", K.DEVEL), ("x", None, K.OTHER)],
)
def test_parse_banner(raw: str, upstream: str | None, kind: K) -> None:
    parsed = parse_banner(raw)
    assert (parsed.upstream, parsed.kind) == (upstream, kind)
