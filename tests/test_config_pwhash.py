"""The pure-stdlib crypt verification (firmsift/config_checks/pwhash.py).

Vectors were produced by the reference ``crypt(3)`` (glibc) via Python's ``crypt`` module in
WSL; they are committed so the test needs no ``crypt`` module (the sandbox Python has none)."""

from __future__ import annotations

import pytest

from firmsift.config_checks.pwhash import md5_crypt, scheme_of, verify

# (password, full crypt hash). Reference: glibc crypt(3).
VECTORS = [
    ("password", "$1$abcdefgh$G//4keteveJp0qb8z2DxG/"),
    ("admin", "$1$Xy12Zz00$d2LY9mTzVJTgRJmpP0yoP0"),
    ("test", "$5$rounds=5000$saltsalt$q6kNPzk9GPb3dpYKO2TUS45z2kiVxsUVz7eWVJcih.0"),
    (
        "root",
        "$6$abcdefghijklmnop$4nDfuHH1TwSVgNJQ1W/./r12PyaaU0hjuEbOxA7MHPdX"
        "C7lSkpby7yta8zOusvbCWMMx/qhVFomsCr0O5ab5g.",
    ),
    (
        "1234",
        "$6$rounds=10000$spqr$uVf0zxVABkxrtd.clCxUWPsPRmnzolvQdVV6EYN11Gbk"
        "RC0b2Vm/ENsakCYLBqKlZiUeZlocBouHaSoKSqTKl0",
    ),
]


@pytest.mark.parametrize(("password", "crypt_hash"), VECTORS)
def test_verify_accepts_the_right_password(password: str, crypt_hash: str) -> None:
    assert verify(password.encode(), crypt_hash) is True


@pytest.mark.parametrize(("password", "crypt_hash"), VECTORS)
def test_verify_rejects_a_wrong_password(password: str, crypt_hash: str) -> None:
    assert verify(b"definitely-not-it", crypt_hash) is False


def test_md5_crypt_matches_openssl_default_salt() -> None:
    # openssl passwd -1 -salt abcdefgh password
    assert md5_crypt(b"password", "abcdefgh") == "$1$abcdefgh$G//4keteveJp0qb8z2DxG/"


def test_rounds_default_is_dropped_from_the_output() -> None:
    # $5$ with the default 5000 rounds renders without a rounds= field.
    out = verify(b"test", "$5$saltsalt$q6kNPzk9GPb3dpYKO2TUS45z2kiVxsUVz7eWVJcih.0")
    assert out is True


def test_unsupported_scheme_raises() -> None:
    with pytest.raises(ValueError, match="unsupported"):
        verify(b"x", "not-a-crypt-hash")
    with pytest.raises(ValueError, match="scheme"):
        verify(b"x", "$2y$10$abcdefghijklmnopqrstuv")  # bcrypt is not supported


def test_scheme_of_classifies_without_revealing() -> None:
    assert scheme_of("") == "empty"
    assert scheme_of("*") == "locked"
    assert scheme_of("!") == "locked"
    assert scheme_of("x") == "locked"
    assert scheme_of("$1$ab$cd") == "md5crypt"
    assert scheme_of("$5$ab$cd") == "sha256crypt"
    assert scheme_of("$6$ab$cd") == "sha512crypt"
    assert scheme_of("$y$jd$ab") == "yescrypt"
    assert scheme_of("AbCdEf0123456.") == "des"
