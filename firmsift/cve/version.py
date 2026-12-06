"""Compare free-form upstream versions the way NVD's version ranges need (ADR 0006).

NVD writes ranges as plain strings (``versionEndExcluding: "2.83"``) and upstream projects
use many schemes. A wrong answer is a silent false negative or false positive, so
:func:`compare` returns ``None`` whenever two versions do not clearly share a scheme, and
the caller reports the match as ``undetermined`` instead of guessing.

Rules:
- split into runs of digits and runs of letters; ``.``, ``-``, ``_``, ``+`` and ``~`` only
  separate; a leading ``v`` is dropped;
- numbers compare as integers (``2.10 > 2.9``);
- a pre-release word (``alpha``, ``beta``, ``rc``, ``pre``, ``test``, ``dev``, ``devel`` …)
  sorts *before* the release it precedes (``2.10-devel < 2.10``, ``2.83rc1 < 2.83``);
- a single letter (or ``p``/``patch``/``pl`` before a number) after a number is a later patch
  (``1.1.1d > 1.1.1``, ``7.4p1 > 7.4``);
- the versions are compared up to their first difference; if that difference is a number
  against a letter, or involves a word FirmSift can't place (``2.9`` vs ``2.9-final``), or
  one version starts with a date (``20190808``, six or more digits) and the other doesn't,
  or a date meets a short number there (``0.12.1`` vs ``0.12-20140410``), the schemes
  differ: ``None``. An unknown word *after* the first difference doesn't matter
  (``4.14.275 > 2.4.23_ow2``).
"""

from __future__ import annotations

import re

_TOKEN = re.compile(r"\d+|[a-z]+")
_ALNUM = re.compile(r"[a-z0-9]+")
_SEPARATORS = re.compile(r"[.\-_+~]")
# Ordered from earliest to latest; all sort before the release itself.
_PRE_RELEASE = {
    "dev": 0,
    "devel": 0,
    "snapshot": 0,
    "alpha": 1,
    "a": 1,
    "beta": 2,
    "b": 2,
    "pre": 3,
    "preview": 3,
    "test": 3,
    "rc": 4,
    "cr": 4,
}
_PATCH = {"p", "patch", "pl"}
_DATE_DIGITS = 6

# Token classes, in sort order at one position (_UNKNOWN never orders: it gives None).
_PRE, _END, _LETTER, _NUM, _UNKNOWN = 0, 1, 2, 3, 4
Token = tuple[int, int | str]


def tokens(version: str) -> list[Token] | None:
    """Typed tokens of ``version``; ``None`` if it has characters outside the scheme."""
    text = version.strip().lower()
    if text.startswith("v") and text[1:2].isdigit():
        text = text[1:]
    if not text or not text[0].isalnum():
        return None
    raw: list[str] = []
    for part in _SEPARATORS.split(text):
        if part and not _ALNUM.fullmatch(part):
            return None  # characters outside [a-z0-9] and the separators
        raw.extend(_TOKEN.findall(part))
    out: list[Token] = []
    for i, tok in enumerate(raw):
        if tok.isdigit():
            out.append((_NUM, int(tok)))
        elif tok in _PRE_RELEASE and not (len(tok) == 1 and _single_letter_patch(raw, i)):
            out.append((_PRE, _PRE_RELEASE[tok]))
        elif len(tok) == 1 or tok in _PATCH:
            out.append((_LETTER, tok))
        else:
            out.append((_UNKNOWN, tok))
    return out


def _single_letter_patch(raw: list[str], i: int) -> bool:
    """``a``/``b`` after a number with nothing after it is a patch letter (``0.9.8a``).

    ``1.0a1`` / ``1.0b2`` (a letter followed by a number) stay alpha/beta.
    """
    return i > 0 and raw[i - 1].isdigit() and i == len(raw) - 1


def _is_date(tok: Token) -> bool:
    return tok[0] == _NUM and len(str(tok[1])) >= _DATE_DIGITS


def _first_is_date(toks: list[Token]) -> bool:
    return bool(toks) and _is_date(toks[0])


def compare(a: str, b: str) -> int | None:
    """-1, 0 or 1 like ``cmp(a, b)``; ``None`` when the order can't be decided."""
    ta, tb = tokens(a), tokens(b)
    if ta is None or tb is None:
        return None
    if _first_is_date(ta) != _first_is_date(tb):
        return None
    for i in range(max(len(ta), len(tb))):
        x: Token = ta[i] if i < len(ta) else (_END, 0)
        y: Token = tb[i] if i < len(tb) else (_END, 0)
        if x != y:
            return _first_difference(x, y)
    return 0


def _first_difference(x: Token, y: Token) -> int | None:
    if _UNKNOWN in (x[0], y[0]):
        return None
    if x[0] == y[0] == _NUM and _is_date(x) != _is_date(y):
        return None  # ``0.12.1`` vs ``0.12-20140410``: a release number against a date tag
    if x[0] == y[0]:
        return _order(x[1], y[1])
    # A number against a letter at the same place: two schemes (``1.0a`` vs ``1.0.1``).
    if {x[0], y[0]} == {_NUM, _LETTER}:
        return None
    return -1 if x[0] < y[0] else 1


def _order(x: int | str, y: int | str) -> int:
    """Order two values of one token class (both numbers, or both words)."""
    if isinstance(x, int) and isinstance(y, int):
        return -1 if x < y else 1
    return -1 if str(x) < str(y) else 1
