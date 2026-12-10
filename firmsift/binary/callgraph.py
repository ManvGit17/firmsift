"""Reachability over one binary's call graph, with a sound treatment of indirect calls.

Ghidra resolves direct calls and MIPS GOT calls, but not calls through function pointers.
Following Sysfilter (DeMarinis et al., RAID 2020), every unresolved indirect call site is
assumed to call **every address-taken function** of the same binary. A call to an import
counts as such a site too: library code can call back through any pointer the binary handed
it (``__libc_start_main(main)``, ``qsort``, ``signal``, ``atexit``). That over-approximates
(more functions look reachable than really are) but never under-approximates, which is the
safe direction for The reachability filter: "unreachable" must mean unreachable.

When the analysis is incomplete (it failed, timed out, or is a kernel module with no call
graph), nothing is declared unreachable: ``decided`` is False and every function counts as
reachable.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from firmsift.schemas import AnalysisStatus, BinaryAnalysis


@dataclass(frozen=True)
class Reachability:
    reachable: frozenset[str]  # function addresses
    unreachable: frozenset[str]
    via_indirect: frozenset[str]  # reached only because an indirect site or import might call them
    decided: bool  # False: the analysis can't support "unreachable"; all count as reachable


def reachable(analysis: BinaryAnalysis, roots: Iterable[str] | None = None) -> Reachability:
    """Functions reachable from ``roots`` (default: the binary's entry, init and exports)."""
    functions = {f.address: f for f in analysis.functions}
    if analysis.status is not AnalysisStatus.OK or analysis.kind != "userland":
        return Reachability(frozenset(functions), frozenset(), frozenset(), decided=False)

    calls: dict[str, set[str]] = {}
    callbacks: set[str] = set()  # functions that call an import, which may call back
    for e in analysis.edges:
        if e.callee in functions:
            calls.setdefault(e.caller, set()).add(e.callee)
        elif e.callee.startswith("import:"):
            callbacks.add(e.caller)
    taken = {a for a, f in functions.items() if f.address_taken}
    start = {a for a, f in functions.items() if f.roots} if roots is None else set(roots)

    def closure(seeds: set[str], *, indirect: bool) -> set[str]:
        seen, todo, opened = set(), [a for a in seeds if a in functions], False
        while todo:
            a = todo.pop()
            if a in seen:
                continue
            seen.add(a)
            todo.extend(calls.get(a, ()))
            if indirect and not opened and (functions[a].indirect_sites or a in callbacks):
                opened = True  # one reachable indirect site may call any address-taken function
                todo.extend(taken)
        return seen

    direct_only = closure(start, indirect=False)
    full = closure(start, indirect=True)
    return Reachability(
        reachable=frozenset(full),
        unreachable=frozenset(functions) - full,
        via_indirect=frozenset(full - direct_only),
        decided=True,
    )


def dot(analysis: BinaryAnalysis) -> str:
    """The call graph in Graphviz format; unreachable functions are grey, imports boxes."""
    reach = reachable(analysis)
    label = {f.address: f.name or f.address for f in analysis.functions}

    def q(text: str) -> str:
        return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'

    lines = [f"digraph {q(analysis.sha256[:16])} {{", "  node [shape=ellipse];"]
    for f in analysis.functions:
        attrs = []
        if f.address in reach.unreachable:
            attrs.append("color=grey fontcolor=grey")
        if f.roots:
            attrs.append("penwidth=2")
        if f.address_taken:
            attrs.append("style=dashed")
        lines.append(f"  {q(f.address)} [{' '.join([f'label={q(label[f.address])}', *attrs])}];")
    for imp in sorted({e.callee for e in analysis.edges if e.callee.startswith("import:")}):
        lines.append(f"  {q(imp)} [label={q(imp[7:])} shape=box];")
    for e in analysis.edges:
        style = " [style=dotted]" if e.kind == "computed" else ""
        lines.append(f"  {q(e.caller)} -> {q(e.callee)}{style};")
    lines.append("}")
    return "\n".join(lines) + "\n"
