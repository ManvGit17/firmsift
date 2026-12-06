"""Turn distribution package versions into upstream versions, without inventing certainty.

OpenWrt writes versions in two schemes (both seen on real images, ADR 0005):

=========================  ==========================  ===================================
shape                      19.07 example               24.10 example
=========================  ==========================  ===================================
release + package release  ``2.80-16.3``               ``2.93-r1``
git snapshot               ``2019-08-08-ca8c2bd2-8``   ``2024.09.15~5ace39b0-r3``
LuCI snapshot              ``git-22.099.58928-786ebc9-1``  ``26.205.85413~cac97ed``
commit-count snapshot      --                          ``1674~443ec4032a``
snapshot after a release   ``2.4.7.git-2019-05-25-3``  --
kernel                     ``4.14.275-1-<vermagic>``   ``6.6.144~<vermagic>-r1``
kmod (kernel + backports)  ``4.14.275+4.19.237-1-1``   ``6.6.144.6.12.96-r1``
=========================  ==========================  ===================================

A git snapshot has **no** upstream release version: claiming one would hide fixes that the
snapshot may already contain. Callers can still use a version banner from the binary.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from firmsift.schemas import VersionKind

_PKG_RELEASE_R = re.compile(r"(?P<base>.+)-(?P<rel>r\d+)")
_PKG_RELEASE_OLD = re.compile(r"(?P<base>.+)-(?P<rel>\d+(?:\.\d+)?)")
_DATE_ONLY = re.compile(r"\d{4}-\d{2}(?:-\d{2})?")
_SNAPSHOT_DATE = re.compile(
    r"(?P<y>\d{4})[-.](?P<m>\d{2})[-.](?P<d>\d{2})[-~](?P<commit>[0-9a-f]{7,40})"
)
_SNAPSHOT_LUCI = re.compile(
    r"(?:git-)?(?P<stamp>\d{2}\.\d{3}\.\d{5})[-~](?P<commit>[0-9a-f]{7,40})"
)
_SNAPSHOT_COUNT = re.compile(r"(?P<count>\d+)~(?P<commit>[0-9a-f]{7,40})")
_BASE_SNAPSHOT = re.compile(r"(?P<base>\d+(?:\.\d+)+)\.git-(?P<date>\d{4}-\d{2}-\d{2})")
_RELEASE = re.compile(r"\d+(?:\.\d+)*[a-z]?\d*(?:[-_.~]?(?:rc|beta|alpha|pre|p)\d+)?")
_DEVEL = re.compile(r"(?P<base>\d+(?:\.\d+)+)-devel")
_KERNEL = re.compile(r"(?P<kernel>\d+\.\d+(?:\.\d+)?)(?=$|[-~+.])")


@dataclass(frozen=True)
class ParsedVersion:
    raw: str
    upstream: str | None
    kind: VersionKind
    release: str | None = None  # the distribution's package release ("16.3", "r1")
    snapshot_date: str | None = None  # YYYY-MM-DD
    commit: str | None = None


def strip_release(raw: str) -> tuple[str, str | None]:
    """Split off the distribution package release: ``2.80-16.3`` -> ``("2.80", "16.3")``."""
    value = raw.strip()
    if m := _PKG_RELEASE_R.fullmatch(value):
        return m["base"], m["rel"]
    if _DATE_ONLY.fullmatch(value):  # "2019-06-16" is a date, not "2019-06" release 16
        return value, None
    if m := _PKG_RELEASE_OLD.fullmatch(value):
        return m["base"], m["rel"]
    return value, None


def _classify(base: str, raw: str, release: str | None) -> ParsedVersion:  # noqa: PLR0911 - a table
    if m := _SNAPSHOT_DATE.fullmatch(base):
        date = f"{m['y']}-{m['m']}-{m['d']}"
        return ParsedVersion(raw, None, VersionKind.SNAPSHOT, release, date, m["commit"])
    if m := _SNAPSHOT_LUCI.fullmatch(base):
        return ParsedVersion(raw, None, VersionKind.SNAPSHOT, release, None, m["commit"])
    if m := _SNAPSHOT_COUNT.fullmatch(base):
        return ParsedVersion(raw, None, VersionKind.SNAPSHOT, release, None, m["commit"])
    if m := _BASE_SNAPSHOT.fullmatch(base):
        return ParsedVersion(raw, m["base"], VersionKind.BASE_SNAPSHOT, release, m["date"])
    if _DEVEL.fullmatch(base):
        return ParsedVersion(raw, base, VersionKind.DEVEL, release)
    if _RELEASE.fullmatch(base):
        return ParsedVersion(raw, base, VersionKind.RELEASE, release)
    return ParsedVersion(raw, None, VersionKind.OTHER, release)


def parse_version(raw: str) -> ParsedVersion:
    """Parse an ordinary package version (not the kernel, not a kmod)."""
    value = raw.strip()
    if not value:
        return ParsedVersion(raw, None, VersionKind.UNKNOWN)
    base, release = strip_release(value)
    return _classify(base, raw, release)


def parse_banner(raw: str) -> ParsedVersion:
    """A version printed by the binary itself (``BusyBox v1.30.1`` -> ``1.30.1``)."""
    value = raw.strip()
    if _DEVEL.fullmatch(value):
        return ParsedVersion(raw, value, VersionKind.DEVEL)
    if _RELEASE.fullmatch(value):
        return ParsedVersion(raw, value, VersionKind.RELEASE)
    return ParsedVersion(raw, None, VersionKind.OTHER)


def parse_kernel(raw: str) -> ParsedVersion:
    """``4.14.275-1-<hash>`` / ``6.6.144~<hash>-r1`` -> ``4.14.275`` / ``6.6.144``."""
    value = raw.strip()
    if m := _KERNEL.match(value):
        _, release = strip_release(value)
        return ParsedVersion(raw, m["kernel"], VersionKind.RELEASE, release)
    return ParsedVersion(raw, None, VersionKind.UNKNOWN)


def parse_kmod(raw: str, kernel: str | None) -> ParsedVersion:
    """The part of a kmod version after the kernel version.

    ``4.14.275+4.19.237-1-1`` -> backports ``4.19.237``; ``6.6.144.6.12.96-r1`` ->
    ``6.12.96``; ``4.14.275-1`` -> nothing (the module is built from the kernel itself).
    """
    value = raw.strip()
    if kernel and value.startswith(kernel) and value[len(kernel) : len(kernel) + 1] in ("+", "."):
        rest = value[len(kernel) + 1 :]
        base, release = strip_release(rest)
        m = _KERNEL.match(base)
        if m and (m.end() == len(base) or base[m.end()] == "-"):  # "4.19.237-1": backports-1
            return ParsedVersion(raw, m["kernel"], VersionKind.RELEASE, release)
        return _classify(base, raw, release)
    if kernel and value.startswith(kernel):
        return ParsedVersion(raw, None, VersionKind.UNKNOWN, strip_release(value)[1])
    return parse_version(value)
