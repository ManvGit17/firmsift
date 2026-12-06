"""Fix data for userland CVEs (ADR 0008): which files and functions did the fix change?

Sources, best first:

- ``fix_diff``: the fix commit's diff, fetched by ``refdata`` from an NVD reference that
  points into the component's **own upstream repository** (:data:`UPSTREAM`). A diff from
  another project (NVD often lists downstream fixes, or other projects' fixes for the same
  protocol flaw) says nothing about this component's code and is ignored. Functions come
  from the hunk headers and from function definitions inside the hunks; only C sources
  count (tests, docs and build files are dropped).
- ``description``: identifiers the NVD description names as functions (``foo()``, "the foo
  function"), BusyBox applets ("the awk applet"), and OpenWrt projects;
- ``none``.

A diff file is attacker-adjacent text from the internet: it is only parsed, never applied.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal
from urllib.parse import unquote

from firmsift.reachability.refdata import patch_url

FixSource = Literal["fix_diff", "description", "none"]
SOURCE_EXT = (".c", ".h", ".cc", ".cpp", ".cxx", ".S", ".s")
_NOT_CODE_DIRS = ("test", "tests", "testsuite", "testing", "doc", "docs", "examples", "fuzz")
_C_KEYWORDS = frozenset(
    {"if", "for", "while", "switch", "return", "sizeof", "else", "do", "case", "defined",
     "typeof", "__attribute__", "struct", "union", "enum"}
)  # fmt: skip

# The upstream repositories of the corpus's components: a fix diff counts only from these.
UPSTREAM: dict[str, tuple[str, ...]] = {
    "busybox": (r"git\.busybox\.net/busybox", r"github\.com/mirror/busybox"),
    "dnsmasq": (r"thekelleys\.org\.uk/.*dnsmasq",),
    "dropbear": (r"github\.com/mkj/dropbear", r"matt\.ucc\.asn\.au"),
    "hostapd": (r"w1\.fi/",),
    "wpa_supplicant": (r"w1\.fi/",),
    "musl": (r"git\.musl-libc\.org/.*musl", r"github\.com/bminor/musl"),
    "u-boot": (
        r"source\.denx\.de/u-boot/u-boot",
        r"git\.u-boot-project\.org/u-boot/u-boot",
        r"git\.denx\.de/.*u-boot",
        r"github\.com/u-boot/u-boot",
    ),
    "openwrt": (r"git\.openwrt\.org/", r"github\.com/openwrt/"),
    "ppp": (r"github\.com/(paulusmack|ppp-project)/ppp",),
    "json-c": (r"github\.com/json-c/json-c",),
    "lua": (r"github\.com/lua/lua",),
    "mbedtls": (r"github\.com/(ARMmbed|Mbed-TLS)/mbedtls",),
}


def upstream_ok(component: str, url: str) -> bool:
    """Is ``url`` a commit in the component's own repository?"""
    patterns = UPSTREAM.get(component)
    text = unquote(url)
    if patterns:
        return any(re.search(p, text) for p in patterns)
    # Unknown component: a GitHub repository named like it is the only accepted source.
    m = re.match(r"https://github\.com/[\w.-]+/([\w.-]+)/", text)
    return bool(m and m.group(1).lower() == component.lower())


# ------------------------------------------------------------------------ diff parsing


@dataclass(frozen=True)
class Change:
    """One source file a fix changed."""

    path: str
    functions: tuple[str, ...]  # functions whose bodies or definitions changed
    static: tuple[str, ...]  # the subset whose definition line FirmSift saw as ``static``
    outside_functions: bool  # some changed lines are outside any function FirmSift saw
    added: bool  # the fix created the file


_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@ ?(.*)$")
_FUNC_DEF = re.compile(r"^(?!\s)(?:[\w\s\*]+?[\s\*])?([A-Za-z_]\w*)\s*\([^;]*$")


def _function_name(line: str) -> str | None:
    """The function a C definition line (or a git hunk-header context) starts, if any."""
    text = line.strip()
    if not text or text.startswith(("#", "/", "*", "}", "{")) or text.endswith(";"):
        return None
    m = _FUNC_DEF.match(text)
    if not m or m.group(1) in _C_KEYWORDS:
        return None
    if "=" in text.split("(", 1)[0]:
        return None
    return m.group(1)


def _is_static(line: str) -> bool:
    return bool(re.match(r"^\s*(static|STATIC)\b", line))


def is_code_path(path: str) -> bool:
    parts = path.lower().split("/")
    if any(p in _NOT_CODE_DIRS for p in parts[:-1]):
        return False
    return path.endswith(SOURCE_EXT)


def _nested(lines: list[str]) -> str | None:
    """A diff that adds a ``.patch`` file (Alpine aports): the inner patch's text."""
    inner = [ln[1:] for ln in lines if ln.startswith("+")]
    text = "\n".join(inner)
    return text if "\n+++ " in text or text.startswith("+++ ") else None


def parse_patch(text: str, _depth: int = 0) -> list[Change]:  # noqa: PLR0912, PLR0915
    """The source files and functions a unified diff (or a git mbox) changes."""
    out: list[Change] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if not (line.startswith("--- ") and i + 1 < len(lines) and lines[i + 1].startswith("+++ ")):
            i += 1
            continue
        old = line[4:].split("\t")[0].strip()
        new = lines[i + 1][4:].split("\t")[0].strip()
        path = new if new != "/dev/null" else old
        path = re.sub(r"^[ab]/", "", path)
        added = old == "/dev/null"
        i += 2
        body: list[str] = []
        while i < len(lines) and not (
            lines[i].startswith("--- ") and i + 1 < len(lines) and lines[i + 1].startswith("+++ ")
        ):
            if lines[i].startswith("diff --git ") or lines[i].startswith("Index: "):
                break
            body.append(lines[i])
            i += 1
        if path.endswith((".patch", ".diff")) and _depth == 0:
            inner = _nested(body)
            if inner:
                out += parse_patch(inner, _depth + 1)
            continue
        if not is_code_path(path):
            continue
        functions: dict[str, bool] = {}
        outside = False
        current: str | None = None
        current_static = False
        for b in body:
            m = _HUNK.match(b)
            if m:
                current = _function_name(m.group(1))
                current_static = _is_static(m.group(1))
                continue
            if not b or b[0] not in " +-":
                continue
            content = b[1:]
            name = _function_name(content)
            if name and not content.startswith((" ", "\t")):
                current, current_static = name, _is_static(content)
                if b[0] in "+-":
                    functions[name] = functions.get(name, False) or current_static
                continue
            if content.startswith("}") and b[0] == " ":
                current = None  # the end of the enclosing function
                continue
            if b[0] in "+-" and content.strip():
                if current:
                    functions[current] = functions.get(current, False) or current_static
                else:
                    outside = True
        out.append(
            Change(
                path=path,
                functions=tuple(sorted(functions)),
                static=tuple(sorted(f for f, s in functions.items() if s)),
                outside_functions=outside,
                added=added,
            )
        )
    return out


# ------------------------------------------------------------------- descriptions

_DESC_CALL = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{2,})\(\)")
_DESC_THE_FUNCTION = re.compile(r"\b(?:the|in) ([A-Za-z_][A-Za-z0-9_]*_[A-Za-z0-9_]*) function\b")
_DESC_APPLET = re.compile(r"\b([a-z][a-z0-9_.-]{1,30}) applet\b")
_NOT_APPLETS = frozenset(
    {"any", "an", "the", "this", "that", "each", "other", "busybox", "affected", "vulnerable",
     "same", "one", "specific", "certain", "every", "some", "its"}
)  # fmt: skip


def description_functions(text: str) -> list[str]:
    names = set(_DESC_CALL.findall(text)) | set(_DESC_THE_FUNCTION.findall(text))
    return sorted(n for n in names if n not in _C_KEYWORDS)


def description_applets(text: str) -> list[str]:
    return sorted({a for a in _DESC_APPLET.findall(text) if a not in _NOT_APPLETS})


# --------------------------------------------------------------------- per CVE


@dataclass(frozen=True)
class FixData:
    source: FixSource
    changes: tuple[Change, ...] = ()
    functions: tuple[str, ...] = ()  # from the diff, or named in the description
    applets: tuple[str, ...] = ()  # BusyBox applets the description names
    projects: tuple[str, ...] = ()  # OpenWrt projects (repositories, packages) the fix is in
    urls: tuple[str, ...] = ()  # the diffs used
    ignored_urls: tuple[str, ...] = ()  # diffs from other repositories
    notes: tuple[str, ...] = field(default=())

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"source": self.source}
        if self.changes:
            out["changes"] = [
                {
                    "path": c.path,
                    "functions": list(c.functions),
                    **({"static": list(c.static)} if c.static else {}),
                    **({"outside_functions": True} if c.outside_functions else {}),
                }
                for c in self.changes[:20]
            ]
        for key in ("functions", "applets", "projects", "urls", "ignored_urls", "notes"):
            value = getattr(self, key)
            if value:
                out[key] = list(value)[:20]
        return out


_OPENWRT_REPO = re.compile(r"[?;&]p=(?:project/)?([\w.+-]+?)(?:\.git)?(?:[;&]|$)")
_OPENWRT_GH = re.compile(r"github\.com/openwrt/([\w.+-]+)/")
_OPENWRT_PKG = re.compile(r"^package/(?:[\w.+-]+/)+?([\w.+-]+)/(?:Makefile|src/|files/|patches/)")


def openwrt_projects(
    urls: Iterable[str], changes: Iterable[Change], all_paths: Iterable[str]
) -> list[str]:
    """OpenWrt projects a fix lives in: sub-repositories, or packages of the main tree."""
    out: set[str] = set()
    for url in urls:
        text = unquote(url)
        m = _OPENWRT_REPO.search(text) or _OPENWRT_GH.search(text)
        if m and m.group(1) not in ("openwrt", "openwrt.git"):
            out.add(m.group(1))
    for path in all_paths:
        m = _OPENWRT_PKG.match(path)
        if m:
            out.add(m.group(1))
    return sorted(out)


def _diff_paths(text: str) -> list[str]:
    return [
        re.sub(r"^[ab]/", "", m.group(1))
        for m in re.finditer(r"^\+\+\+ (\S+)", text, re.M)
        if m.group(1) != "/dev/null"
    ]


def fix_data(
    component: str,
    references: Iterable[str],
    patches: Mapping[str, Mapping[str, Any]],
    patch_dir: Path,
    description: str | None,
) -> FixData:
    """Fix data for one (component, CVE) pair from its NVD references and description."""
    urls = sorted({u for u in map(patch_url, references) if u})
    used: list[str] = []
    ignored: list[str] = []
    changes: list[Change] = []
    paths: list[str] = []
    for url in urls:
        entry = patches.get(url, {})
        if "file" not in entry:
            continue
        if not upstream_ok(component, url):
            ignored.append(url)
            continue
        text = (patch_dir / str(entry["file"])).read_text(errors="replace")
        used.append(url)
        changes += parse_patch(text)
        paths += _diff_paths(text)
    desc = description or ""
    projects = openwrt_projects(used, changes, paths) if component == "openwrt" else []
    applets = description_applets(desc) if component == "busybox" else []
    if changes or projects:
        merged: dict[str, Change] = {}
        for c in changes:
            prev = merged.get(c.path)
            if prev is None:
                merged[c.path] = c
            else:
                merged[c.path] = Change(
                    c.path,
                    tuple(sorted(set(prev.functions) | set(c.functions))),
                    tuple(sorted(set(prev.static) | set(c.static))),
                    prev.outside_functions or c.outside_functions,
                    prev.added or c.added,
                )
        functions = sorted({f for c in merged.values() for f in c.functions})
        return FixData(
            "fix_diff",
            tuple(merged[p] for p in sorted(merged)),
            tuple(functions),
            tuple(applets),
            tuple(projects),
            tuple(used),
            tuple(ignored),
        )
    functions = description_functions(desc)
    if functions or applets:
        return FixData(
            "description",
            functions=tuple(functions),
            applets=tuple(applets),
            ignored_urls=tuple(ignored),
        )
    return FixData("none", ignored_urls=tuple(ignored))
