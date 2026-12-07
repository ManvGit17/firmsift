"""Pure-stdlib Unix password-hash verification, for the hygiene checks (Phase 7).

The scanner runs in the pinned unblob image, whose Python (3.14) has no ``crypt`` module,
so the MD5-crypt and SHA-256/512-crypt algorithms are reimplemented here on top of
``hashlib``. They are used only to test a shipped firmware hash against a small list of
known-weak passwords **inside the sandbox**; the password itself is never returned, only the
index of the list entry that matched.

Supported ``$id$`` prefixes: ``$1$`` (MD5-crypt), ``$5$`` (SHA-256-crypt), ``$6$``
(SHA-512-crypt), including the optional ``rounds=`` parameter of the SHA variants. DES
(no prefix) is not supported: it needs ``crypt(3)`` and is reported untested.

This module is stdlib-only (``hashlib``) so ``scan.py`` can import it in the sandbox.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from typing import Any

ITOA64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
MD5_MAGIC = "$1$"
SHA_ROUNDS_DEFAULT = 5000
SHA_ROUNDS_MIN = 1000
SHA_ROUNDS_MAX = 999_999_999


def _b64_from_24bit(b2: int, b1: int, b0: int, n: int, out: list[str]) -> None:
    """The crypt base64 of three bytes, ``n`` output characters (the crypt-specific order)."""
    w = (b2 << 16) | (b1 << 8) | b0
    for _ in range(n):
        out.append(ITOA64[w & 0x3F])
        w >>= 6


def md5_crypt(password: bytes, salt: str) -> str:
    """glibc/BSD MD5-crypt (``$1$``). ``salt`` is the raw salt (no magic, no trailing ``$``)."""
    salt_b = salt.encode()
    ctx = hashlib.md5(password + MD5_MAGIC.encode() + salt_b)  # noqa: S324 - verifying firmware
    alt = hashlib.md5(password + salt_b + password).digest()  # noqa: S324
    plen = len(password)
    ctx.update(alt * (plen // 16) + alt[: plen % 16])
    i = plen
    while i:
        ctx.update(b"\x00" if i & 1 else password[:1])
        i >>= 1
    final = ctx.digest()
    for i in range(1000):
        h = hashlib.md5()  # noqa: S324
        h.update(password if i & 1 else final)
        if i % 3:
            h.update(salt_b)
        if i % 7:
            h.update(password)
        h.update(final if i & 1 else password)
        final = h.digest()
    out: list[str] = []
    order = ((0, 6, 12), (1, 7, 13), (2, 8, 14), (3, 9, 15), (4, 10, 5))
    for a, b, c in order:
        _b64_from_24bit(final[a], final[b], final[c], 4, out)
    _b64_from_24bit(0, 0, final[11], 2, out)
    return f"{MD5_MAGIC}{salt}${''.join(out)}"


def _sha_crypt(
    password: bytes, salt: str, rounds: int, hasher: Callable[..., Any], size: int
) -> str:
    salt_b = salt.encode()
    b = hashlib.new(hasher().name, password + salt_b + password).digest()
    a = hashlib.new(hasher().name, password + salt_b)
    plen = len(password)
    a.update(b * (plen // size) + b[: plen % size])
    i = plen
    while i:
        a.update(b if i & 1 else password)
        i >>= 1
    alt = a.digest()
    dp = hashlib.new(hasher().name)
    for _ in range(plen):
        dp.update(password)
    p = dp.digest()
    p_seq = p * (plen // size) + p[: plen % size]
    ds = hashlib.new(hasher().name)
    for _ in range(16 + alt[0]):
        ds.update(salt_b)
    s = ds.digest()
    s_seq = s * (len(salt_b) // size) + s[: len(salt_b) % size]
    for i in range(rounds):
        c = hashlib.new(hasher().name)
        c.update(p_seq if i & 1 else alt)
        if i % 3:
            c.update(s_seq)
        if i % 7:
            c.update(p_seq)
        c.update(alt if i & 1 else p_seq)
        alt = c.digest()
    out: list[str] = []
    if size == 32:
        groups = [
            (0, 10, 20),
            (21, 1, 11),
            (12, 22, 2),
            (3, 13, 23),
            (24, 4, 14),
            (15, 25, 5),
            (6, 16, 26),
            (27, 7, 17),
            (18, 28, 8),
            (9, 19, 29),
        ]
        for a3, b3, c3 in groups:
            _b64_from_24bit(alt[a3], alt[b3], alt[c3], 4, out)
        _b64_from_24bit(0, alt[31], alt[30], 3, out)
        magic = "$5$"
    else:
        groups = [
            (0, 21, 42),
            (22, 43, 1),
            (44, 2, 23),
            (3, 24, 45),
            (25, 46, 4),
            (47, 5, 26),
            (6, 27, 48),
            (28, 49, 7),
            (50, 8, 29),
            (9, 30, 51),
            (31, 52, 10),
            (53, 11, 32),
            (12, 33, 54),
            (34, 55, 13),
            (56, 14, 35),
            (15, 36, 57),
            (37, 58, 16),
            (59, 17, 38),
            (18, 39, 60),
            (40, 61, 19),
            (62, 20, 41),
        ]
        for a3, b3, c3 in groups:
            _b64_from_24bit(alt[a3], alt[b3], alt[c3], 4, out)
        _b64_from_24bit(0, 0, alt[63], 2, out)
        magic = "$6$"
    rounds_part = "" if rounds == SHA_ROUNDS_DEFAULT else f"rounds={rounds}$"
    return f"{magic}{rounds_part}{salt}${''.join(out)}"


def verify(password: bytes, crypt_hash: str) -> bool:
    """Does ``password`` produce ``crypt_hash``? Unsupported schemes raise ``ValueError``."""
    parts = crypt_hash.split("$")
    if len(parts) < 4 or parts[0] != "":
        raise ValueError("unsupported hash format")
    scheme = parts[1]
    # Compare only the trailing digest field: the salt and rounds come from ``crypt_hash``
    # itself, and an explicit ``rounds=5000`` (the default) is formatted differently by
    # different implementations while giving the same digest.
    want = crypt_hash.rsplit("$", 1)[-1]
    if scheme == "1":
        return md5_crypt(password, parts[2]).rsplit("$", 1)[-1] == want
    if scheme in ("5", "6"):
        hasher = hashlib.sha256 if scheme == "5" else hashlib.sha512
        size = 32 if scheme == "5" else 64
        rounds = SHA_ROUNDS_DEFAULT
        salt = parts[2]
        if salt.startswith("rounds="):
            rounds = min(max(int(salt[7:]), SHA_ROUNDS_MIN), SHA_ROUNDS_MAX)
            salt = parts[3]
        return _sha_crypt(password, salt[:16], rounds, hasher, size).rsplit("$", 1)[-1] == want
    raise ValueError(f"unsupported hash scheme ${scheme}$")


def scheme_of(crypt_hash: str) -> str:
    """Classify a shadow password field without revealing it."""
    if crypt_hash in ("", "!", "*", "x", "!!"):
        return "locked" if crypt_hash in ("!", "*", "!!", "x") else "empty"
    if crypt_hash.startswith("!") or crypt_hash.startswith("*"):
        return "locked"
    table = {
        "$1$": "md5crypt",
        "$5$": "sha256crypt",
        "$6$": "sha512crypt",
        "$2a$": "bcrypt",
        "$2y$": "bcrypt",
        "$y$": "yescrypt",
    }
    for prefix, name in table.items():
        if crypt_hash.startswith(prefix):
            return name
    if crypt_hash.startswith("$"):
        return "other"
    return "des"
