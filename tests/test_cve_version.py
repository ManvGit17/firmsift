"""The version comparator behind NVD range checks (firmsift/cve/version.py)."""

from __future__ import annotations

import pytest

from firmsift.cve.version import compare


@pytest.mark.parametrize(
    ("a", "b", "expected"),
    [
        # plain numeric ordering, including different lengths
        ("2.80", "2.83", -1),
        ("2.10", "2.9", 1),
        ("1.30.1", "1.34.0", -1),
        ("1.36.1", "1.36.1", 0),
        ("5.10", "5.10.1", -1),
        ("4.14.275", "4.14.275", 0),
        ("2019.78", "2020.79", -1),
        ("2024.86", "2022.83", 1),
        ("v2.9", "2.9", 0),
        ("1.1.24", "1.2.0", -1),
        # a trailing letter or pN is a later patch
        ("1.1.1d", "1.1.1", 1),
        ("1.1.1d", "1.1.1e", -1),
        ("0.9.8a", "0.9.8", 1),
        ("7.4p1", "7.4", 1),
        ("7.4p1", "7.5", -1),
        # pre-releases sort before the release
        ("2.10-devel", "2.10", -1),
        ("2.10-devel", "2.9", 1),
        ("2.83rc1", "2.83", -1),
        ("2.86test1", "2.86", -1),
        ("2.86test1", "2.85", 1),
        ("1.0-alpha", "1.0-beta", -1),
        ("1.0beta2", "1.0rc1", -1),
        ("1.0a1", "1.0", -1),
        # separators are equivalent
        ("2.4.7", "2_4_7", 0),
        # an unknown word after the first difference does not matter (old NVD kernel entries)
        ("4.14.275", "2.4.23_ow2", 1),
        ("4.14.275", "2.6.11_rc1_bk6", 1),
        ("4.14.275", "2.6_test9_cvs", 1),
        ("6.6.144", "2.6.29.rc2-git1", 1),
    ],
)
def test_order(a: str, b: str, expected: int) -> None:
    assert compare(a, b) == expected
    assert compare(b, a) == -expected


@pytest.mark.parametrize(
    ("a", "b"),
    [
        ("20190808", "2.9"),  # a date against a release number
        ("20240915", "1.0"),
        ("1.0a", "1.0.1"),  # a letter against a number in the same place
        ("2.9", "2.9-final"),  # an unknown word at the first difference
        ("2.4.23_ow2", "2.4.23_bk1"),
        ("0.12.1", "0.12-20140410"),  # json-c's dated tag; found by the NVD API cross-check
        ("", "1.0"),
        ("*", "1.0"),
        ("1.0 beta", "1.0"),  # a space is not a separator
    ],
)
def test_incomparable(a: str, b: str) -> None:
    assert compare(a, b) is None
    assert compare(b, a) is None
