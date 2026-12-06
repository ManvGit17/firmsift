"""A small, conservative Kbuild evaluator: is a kernel source file compiled, and how?

Given a source tree's Makefiles (``refdata`` keeps their text), a kernel configuration and
a ``dir/x.c`` path, :func:`Kbuild.file_state` answers ``y`` (built in), ``m`` (built as a
module, with the candidate module names), ``n`` (not compiled) or ``unknown``.

It understands the forms the kernel's own Makefiles use for object lists:
``obj-y``/``obj-m``/``obj-$(CONFIG_X)``, composite objects (``foo-y``, ``foo-objs``,
``foo-$(CONFIG_X)``), directories (``obj-$(CONFIG_X) += sub/``), the top-level and arch lists
(``core-y``, ``drivers-y``, ``net-y``, ``libs-y``, ``lib-y``, ``init-y``), MIPS platform
fragments (``platform-$(CONFIG_X) += ath79/``), ``ifeq``/``ifneq``/``ifdef``/``ifndef`` on
CONFIG values, simple variables, and ``include`` of files in the tree.

The safety rule (ADR 0008): anything it can't evaluate is ``unknown``, never ``n``. A
CONFIG symbol the configuration doesn't mention is unknown; so is a selector or condition
it can't parse. A Makefile that uses ``$(foreach``, ``$(eval``, an unresolved variable in an
object list, or an include it can't follow is *opaque*: an ``n`` that depends on it becomes
``unknown``, because a reference FirmSift can't see might build the file after all. The
caller marks Makefiles a downstream patch changes as opaque too.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

State = Literal["y", "m", "n", "unknown"]

# Lists whose members are linked into the kernel (or descended into) when selected.
OBJECT_LISTS = frozenset(
    {"obj", "lib", "core", "drivers", "net", "libs", "init", "head", "virt", "platform", "subdir"}
)
# Variables whose names look like composite objects but are flags or bookkeeping.
NOT_COMPOSITES = frozenset(
    {
        "ccflags", "asflags", "ldflags", "cflags", "aflags", "cppflags", "subdir-ccflags",
        "subdir-asflags", "extra", "always", "targets", "hostprogs", "clean-files", "header",
        "generic", "mandatory", "load", "no-clean-files", "userprogs", "always-y",
    }
)  # fmt: skip
# Top-level directories: compiled into the kernel, or never compiled into it.
TOP_BUILT = frozenset(
    {"init", "usr", "kernel", "certs", "mm", "fs", "ipc", "security", "crypto", "block",
     "drivers", "sound", "firmware", "net", "lib", "io_uring"}
)  # fmt: skip
TOP_NOT_BUILT = frozenset({"tools", "Documentation", "samples", "scripts", "LICENSES"})
MAX_DEPTH = 24

_ASSIGN = re.compile(r"^([^\s:+?=]+)\s*(\+=|:=|\?=|=)\s*(.*)$")
_VAR = re.compile(r"\$\(([A-Za-z0-9_]+)\)")
_CONFIG_REF = re.compile(r"\$\((CONFIG_[A-Za-z0-9_]+|CPTCFG_[A-Za-z0-9_]+)\)")
_SELECTOR = re.compile(r"^(.+?)-(y|m|objs|\$\((?:CONFIG|CPTCFG)_[A-Za-z0-9_]+\)|)$")
_COND = re.compile(r"^(ifeq|ifneq|ifdef|ifndef)\b\s*(.*)$")


_ORDER: tuple[State, ...] = ("y", "unknown", "m")
_TRI: dict[str, State] = {"y": "y", "m": "m", "n": "n"}


def t_and(*states: State) -> State:
    if "n" in states:
        return "n"
    if "unknown" in states:
        return "unknown"
    return "m" if "m" in states else "y"


def t_or(states: Iterable[State]) -> State:
    """Any ``y`` wins; an ``unknown`` outranks ``m`` because it might be ``y``."""
    seen = set(states)
    for s in _ORDER:
        if s in seen:
            return s
    return "n"


# ----------------------------------------------------------------------------- config


@dataclass(frozen=True)
class Config:
    """A merged kernel configuration; symbols it doesn't mention are unknown.

    With ``kconfig`` (the tree's Kconfig facts, from ``refdata``), an ``n`` is believed only
    for a symbol that has an unconditional prompt and that no possibly-enabled symbol
    ``select``s: Kconfig ignores ``# CONFIG_X is not set`` for a symbol without a prompt, and
    ``select`` turns a symbol on whatever the configuration file says. An ``m`` that a
    possibly built-in symbol selects may become ``y``, so it is unknown too.
    """

    values: Mapping[str, str]
    # Values OpenWrt's kmod packages may set (KCONFIG). A kmod applies only when it is
    # built for the target, so these are possibilities, not facts; "unknown" marks a symbol
    # OpenWrt's build sets in a way FirmSift doesn't evaluate.
    overrides: Mapping[str, frozenset[str]] = field(default_factory=dict)
    kconfig: Mapping[str, Mapping[str, Any]] | None = None
    _memo: dict[str, State] = field(default_factory=dict, compare=False, repr=False)

    def _base(self, sym: str) -> State:
        v = self.values.get(sym)
        if v == "y":  # a built-in symbol stays built in, whatever a kmod asks for
            return "y"
        own = _TRI.get(v or "", "unknown")
        if sym not in self.overrides:
            return own
        possible = set(self.overrides[sym]) | {own}
        if possible <= {"n"}:
            return "n"
        # n or m: either way not built in, so the shipped .ko files decide.
        if possible <= {"n", "m"}:
            return "m"
        return "unknown"

    def tri(self, sym: str, _stack: tuple[str, ...] = ()) -> State:
        if sym in self._memo:
            return self._memo[sym]
        state = self._tri(sym, _stack)
        if not _stack:
            self._memo[sym] = state
        return state

    def _tri(self, sym: str, stack: tuple[str, ...]) -> State:
        base = self._base(sym)
        if self.kconfig is None or base in ("y", "unknown"):
            return base
        # Kconfig names symbols without the CONFIG_ prefix.
        info = self.kconfig.get(sym.removeprefix("CONFIG_"))
        if info is None or sym in stack or len(stack) > MAX_DEPTH:
            return "unknown"
        if base == "n" and (not info.get("prompt") or info.get("prompt_if")):
            return "unknown"
        selectors = [
            self.tri(f"CONFIG_{x}", (*stack, sym)) for x, _cond in info.get("selected_by", [])
        ]
        if base == "n":
            return "n" if all(v == "n" for v in selectors) else "unknown"
        return "m" if all(v in ("n", "m") for v in selectors) else "unknown"

    def expand(self, sym: str) -> str | None:
        """``$(CONFIG_X)`` as make sees it: ``y``, ``m``, ``""``; None if unknown or a string."""
        t = self.tri(sym)
        if t == "unknown":
            return None
        return "" if t == "n" else t


_CONFIG_SET = re.compile(r"^(CONFIG_[A-Za-z0-9_]+)=(.*)$")
_CONFIG_UNSET = re.compile(r"^# (CONFIG_[A-Za-z0-9_]+) is not set\s*$")


def parse_config(texts: Iterable[str]) -> dict[str, str]:
    """Merge OpenWrt's config files in order (generic, target, subtarget): later lines win."""
    out: dict[str, str] = {}
    for text in texts:
        for raw in text.splitlines():
            line = raw.strip()
            m = _CONFIG_SET.match(line)
            if m:
                out[m.group(1)] = m.group(2).strip().strip('"')
                continue
            m = _CONFIG_UNSET.match(line)
            if m:
                out[m.group(1)] = "n"
    return out


# --------------------------------------------------------------------------- makefiles


@dataclass(frozen=True)
class Ref:
    """``<base>-<sel> += <token>`` under the conditions in force at that line."""

    base: str  # "obj", "core", ..., or a composite object's name
    sel: State  # the selector's value, combined with the enclosing conditions
    token: str  # "x.o", "sub/", "arch/mips/kernel/"
    symbols: tuple[str, ...]  # CONFIG symbols the selector and conditions read


@dataclass
class Makefile:
    path: str  # e.g. "drivers/net/Makefile"
    refs: list[Ref] = field(default_factory=list)
    opaque: list[str] = field(default_factory=list)  # why it can't be fully evaluated


def _logical_lines(text: str) -> list[str]:
    out: list[str] = []
    buf = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        out.append(buf + line)
        buf = ""
    if buf:
        out.append(buf)
    return out


def _strip_comment(line: str) -> str:
    i = line.find("#")
    while i > 0 and line[i - 1] == "\\":
        i = line.find("#", i + 1)
    return line if i < 0 else line[:i]


def _split_cond_args(arg: str) -> tuple[str, str] | None:
    arg = arg.strip()
    if arg.startswith("(") and arg.endswith(")"):
        inner = arg[1:-1]
        depth = 0
        for i, c in enumerate(inner):
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
            elif c == "," and depth == 0:
                return inner[:i].strip(), inner[i + 1 :].strip()
        return None
    m = re.fullmatch(r"""(["'])(.*?)\1\s+(["'])(.*?)\3""", arg)
    return (m.group(2), m.group(4)) if m else None


class Kbuild:
    """Evaluates one source tree's Makefiles against one configuration."""

    def __init__(
        self,
        kbuild: Mapping[str, str],
        files: Iterable[str],
        config: Config,
        *,
        arch: str,
        opaque_paths: Iterable[str] = (),
        top_level_defaults: bool = True,
    ) -> None:
        self.texts = kbuild
        self.files = set(files)
        self.config = config
        self.arch = arch
        self.opaque_paths = set(opaque_paths)
        self.top_level_defaults = top_level_defaults
        self._parsed: dict[str, Makefile | None] = {}
        self._dir_memo: dict[str, tuple[State, tuple[str, ...], tuple[str, ...]]] = {}

    # ---- parsing

    def _expand(self, text: str, variables: Mapping[str, str]) -> str | None:
        """Expand ``$(CONFIG_X)`` and simple variables; None when something is unknown."""
        for _ in range(8):
            if "$(" not in text:
                return text
            unknown = False

            def sub(m: re.Match[str]) -> str:
                nonlocal unknown
                name = m.group(1)
                if name.startswith(("CONFIG_", "CPTCFG_")):
                    v = self.config.expand(name)
                elif name in variables:
                    v = variables[name]
                else:
                    v = None
                if v is None:
                    unknown = True
                    return m.group(0)
                return v

            text = _VAR.sub(sub, text)
            if unknown:
                return None
        return None if "$(" in text else text

    def _cond(self, kind: str, arg: str, variables: Mapping[str, str]) -> State:
        if kind in ("ifdef", "ifndef"):
            name = arg.strip()
            if name.startswith(("CONFIG_", "CPTCFG_")):
                v = self.config.expand(name)
            else:
                v = variables.get(name)
            if v is None:
                return "unknown"
            defined = v != ""
            return "y" if defined == (kind == "ifdef") else "n"
        pair = _split_cond_args(arg)
        if pair is None:
            return "unknown"
        a, b = (self._expand(x, variables) for x in pair)
        if a is None or b is None:
            return "unknown"
        return "y" if (a.strip() == b.strip()) == (kind == "ifeq") else "n"

    def makefile(self, path: str, _depth: int = 0) -> Makefile | None:
        if path in self._parsed:
            return self._parsed[path]
        text = self.texts.get(path)
        if text is None:
            self._parsed[path] = None
            return None
        mk = Makefile(path)
        self._parsed[path] = mk  # guards against include cycles
        if path in self.opaque_paths:
            mk.opaque.append("changed by a downstream patch")
        self._parse_into(mk, text, posixpath.dirname(path), {}, _depth)
        return mk

    def _parse_into(  # noqa: PLR0912, PLR0915 - one pass over make's line kinds
        self,
        mk: Makefile,
        text: str,
        directory: str,
        variables: dict[str, str],
        depth: int,
    ) -> None:
        stack: list[tuple[State, tuple[str, ...]]] = []  # (condition, its symbols)
        for raw in _logical_lines(text):
            line = _strip_comment(raw).strip()
            if not line:
                continue
            cm = _COND.match(line)
            if cm:
                syms = tuple(_CONFIG_REF.findall(cm.group(2))) + tuple(
                    s for s in cm.group(2).split() if s.startswith(("CONFIG_", "CPTCFG_"))
                )
                stack.append((self._cond(cm.group(1), cm.group(2), variables), syms))
                continue
            if line.startswith("else"):
                if stack:
                    prev, syms = stack.pop()
                    neg: State = "n" if prev == "y" else "y" if prev == "n" else "unknown"
                    rest = line[4:].strip()
                    em = _COND.match(rest)
                    if em:
                        inner = self._cond(em.group(1), em.group(2), variables)
                        stack.append((t_and(neg, inner), syms + tuple(_CONFIG_REF.findall(rest))))
                    else:
                        stack.append((neg, syms))
                continue
            if line.startswith("endif"):
                if stack:
                    stack.pop()
                continue
            guard = t_and(*(s for s, _ in stack)) if stack else "y"
            guard_syms = tuple(sym for _, syms in stack for sym in syms)
            if guard == "n" and not _SELECTOR.match(line.split(None, 1)[0].rstrip(":+?=")):
                continue  # a switched-off branch: only its object lists are recorded (as n)
            if re.match(r"^-?include\s", line) or line.startswith("sinclude "):
                self._include(mk, line.split(None, 1)[1], directory, variables, depth)
                continue
            if "$(foreach" in line or "$(eval" in line:
                mk.opaque.append(f"uses $(foreach/$(eval: {line[:80]}")
                continue
            am = _ASSIGN.match(line)
            if not am:
                continue
            lhs, op, rhs = am.groups()
            sm = _SELECTOR.match(lhs)
            if not sm:
                if "$(" not in lhs and guard == "y":
                    value = self._expand(rhs, variables)
                    if value is not None:
                        prior = variables.get(lhs, "") if op == "+=" else ""
                        variables[lhs] = (prior + " " + value).strip()
                elif "$(" not in lhs:
                    variables.pop(lhs, None)
                if re.match(r"^\$\(.*\)-", lhs):
                    mk.opaque.append(f"computed list name: {lhs}")
                continue
            base, raw_sel = sm.group(1), sm.group(2)
            if base in NOT_COMPOSITES or base.endswith(("flags", "FLAGS")) or base.isupper():
                continue
            sel_syms: tuple[str, ...] = ()
            if raw_sel in ("y", "objs"):
                sel: State = "y"
            elif raw_sel == "m":
                sel = "m"
            elif raw_sel == "":
                sel = "n"
            else:
                sym = raw_sel[2:-1]
                sel_syms = (sym,)
                v = self.config.expand(sym)
                sel = "unknown" if v is None else _TRI.get(v or "n", "unknown")
            state = t_and(sel, guard)
            listed = base in OBJECT_LISTS
            for tok in rhs.split():
                exp = self._expand(tok, variables)
                if exp is None:
                    if listed:
                        mk.opaque.append(f"unresolved token in {lhs}: {tok}")
                    continue
                for t in exp.split():
                    mk.refs.append(Ref(base, state, t, sel_syms + guard_syms))

    def _include(
        self, mk: Makefile, arg: str, directory: str, variables: dict[str, str], depth: int
    ) -> None:
        target = arg.strip()
        target = target.replace("$(srctree)/$(src)", directory).replace("$(src)", directory)
        target = target.replace("$(srctree)/", "").replace("$(obj)", directory)
        if "$(" in target or " " in target:
            mk.opaque.append(f"include it can't follow: {arg[:80]}")
            return
        target = posixpath.normpath(target)
        text = self.texts.get(target)
        if text is None or depth >= 4:
            mk.opaque.append(f"include not in the tree index: {target}")
            return
        self._parse_into(mk, text, directory, variables, depth + 1)

    # ---- evaluation

    def _makefiles_of(self, directory: str) -> list[Makefile]:
        """The Makefile kbuild reads for a directory (Kbuild wins), plus MIPS Platform files."""
        out: list[Makefile] = []
        for name in ("Kbuild", "Makefile"):
            mk = self.makefile(posixpath.join(directory, name) if directory else name)
            if mk is not None:
                out.append(mk)
                break
        if directory == f"arch/{self.arch}":
            # arch/<arch>/Makefile holds core-y etc. even when a Kbuild file exists.
            if out and out[0].path.endswith("Kbuild"):
                extra = self.makefile(f"{directory}/Makefile")
                if extra is not None:
                    out.append(extra)
            for path in sorted(self.texts):
                if path.startswith(f"{directory}/") and path.endswith("/Platform"):
                    mk = self.makefile(path)
                    if mk is not None:
                        out.append(mk)
        return out

    def _ancestors(self, directory: str) -> list[str]:
        out = []
        while directory:
            directory = posixpath.dirname(directory)
            out.append(directory)
        return out

    def dir_state(
        self, directory: str, depth: int = 0
    ) -> tuple[State, tuple[str, ...], tuple[str, ...]]:
        """Whether kbuild descends into ``directory``: (state, symbols, why-unknown)."""
        if directory in self._dir_memo:
            return self._dir_memo[directory]
        result = self._dir_state(directory, depth)
        self._dir_memo[directory] = result
        return result

    def _dir_state(  # noqa: PLR0911, PLR0912 - one return per kind of answer
        self, directory: str, depth: int
    ) -> tuple[State, tuple[str, ...], tuple[str, ...]]:
        if not directory:
            return "y", (), ()
        parts = directory.split("/")
        if parts[0] in TOP_NOT_BUILT:
            return "n", (), ()
        if parts[0] == "arch" and len(parts) >= 2 and parts[1] != self.arch:
            return "n", (), ()
        if depth > MAX_DEPTH:
            return "unknown", (), ("too deep",)
        results: list[State] = []
        syms: list[str] = []
        why: list[str] = []
        for anc in self._ancestors(directory):
            rel = posixpath.relpath(directory, anc) if anc else directory
            for mk in self._makefiles_of(anc):
                for ref in mk.refs:
                    if ref.base not in OBJECT_LISTS:
                        continue
                    tok = ref.token.rstrip("/")
                    # Tokens are relative to the Makefile's directory, or to the tree root
                    # in the top-level and arch Makefiles (core-y += arch/mips/kernel/).
                    if not ref.token.endswith("/") or tok not in (rel, directory):
                        continue
                    up, up_syms, up_why = self.dir_state(anc, depth + 1)
                    st = t_and(ref.sel, up)
                    if st == "n" and mk.opaque:
                        st = "unknown"
                        why.append(f"{mk.path}: {mk.opaque[0]}")
                    results.append(st)
                    syms += [*ref.symbols, *up_syms]
                    why += list(up_why)
        if not results:
            if len(parts) == 1 and self.top_level_defaults and parts[0] in TOP_BUILT:
                return "y", (), ()
            if len(parts) == 2 and parts[0] == "arch":
                return "y", (), ()
            return "unknown", (), (f"no Makefile references {directory}/",)
        state = t_or(results)
        return (
            state,
            tuple(dict.fromkeys(syms)),
            tuple(dict.fromkeys(why)) if state == "unknown" else (),
        )

    def _object_state(
        self, directory: str, obj: str, depth: int
    ) -> tuple[State, set[str], list[str], list[str]]:
        """State of ``obj`` (``x.o``, relative to ``directory``): state, modules, symbols, why."""
        if depth > MAX_DEPTH:
            return "unknown", set(), [], ["too deep"]
        target = posixpath.join(directory, obj) if directory else obj
        results: list[State] = []
        modules: set[str] = set()
        syms: list[str] = []
        why: list[str] = []
        found = False
        for anc in [directory, *self._ancestors(directory)]:
            rel = posixpath.relpath(target, anc) if anc else target
            for mk in self._makefiles_of(anc):
                for ref in mk.refs:
                    if ref.token != rel or ref.token.endswith("/"):
                        continue
                    found = True
                    dstate, dsyms, dwhy = self.dir_state(anc)
                    if ref.base in OBJECT_LISTS:
                        st = t_and(ref.sel, dstate)
                        if st in ("m", "unknown") and ref.sel != "y":
                            modules.add(posixpath.splitext(posixpath.basename(rel))[0])
                        sub_syms: list[str] = []
                        sub_why: list[str] = []
                    else:
                        comp = ref.base + ".o"
                        cstate, cmods, sub_syms, sub_why = self._object_state(anc, comp, depth + 1)
                        st = t_and(ref.sel, cstate)
                        modules |= cmods
                    if st == "n" and mk.opaque:
                        st = "unknown"
                        why.append(f"{mk.path}: {mk.opaque[0]}")
                    results.append(st)
                    syms += [*ref.symbols, *dsyms, *sub_syms]
                    why += [*dwhy, *sub_why]
        if not found:
            mks = self._makefiles_of(directory)
            if not mks:
                return "unknown", set(), [], [f"no Makefile in {directory or '.'}/"]
            return "unknown", set(), [], [f"{obj} is not referenced by {mks[0].path}"]
        return t_or(results), modules, syms, why

    def outside_build(self, path: str) -> str | None:
        """Why no file under this path is part of the kernel build, or None."""
        parts = path.split("/")
        if parts[0] in TOP_NOT_BUILT:
            return f"{parts[0]}/ is not compiled into the kernel"
        if parts[0] == "arch" and len(parts) > 2 and parts[1] != self.arch:
            return f"other architecture (arch/{parts[1]})"
        return None

    def file_state(self, path: str) -> Built:
        """Is ``path`` (a .c or .S file of this tree) compiled for this configuration?"""
        directory, name = posixpath.split(path)
        outside = self.outside_build(path)
        if outside:
            return Built("n", reason=outside)
        stem, ext = posixpath.splitext(name)
        if ext not in (".c", ".S"):
            return Built("unknown", reason=f"{ext or 'no extension'} file: not compiled on its own")
        if path not in self.files:
            return Built("unknown", reason="not in this source tree")
        state, modules, syms, why = self._object_state(directory, stem + ".o", 0)
        if state == "n":
            reason = "not selected by the configuration"
        elif state == "unknown":
            reason = (
                "; ".join(dict.fromkeys(why))
                or "depends on CONFIG symbols the configuration doesn't set"
            )
        else:
            reason = "built in" if state == "y" else "built as a module"
        return Built(
            state,
            modules=tuple(sorted(modules)),
            symbols=tuple(dict.fromkeys(syms)),
            reason=reason,
        )


@dataclass(frozen=True)
class Built:
    state: State
    modules: tuple[str, ...] = ()  # candidate module names (for m, or unknown via a module)
    symbols: tuple[str, ...] = ()  # CONFIG symbols on the path
    reason: str = ""
