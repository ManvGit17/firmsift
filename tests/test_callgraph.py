"""Reachability with the Sysfilter-style over-approximation of indirect calls (pure)."""

from __future__ import annotations

from typing import Any

from firmsift.binary.callgraph import dot, reachable
from firmsift.schemas import AnalysisStatus, BinaryAnalysis, BinaryFunction, CallEdge


def fn(address: str, **over: Any) -> BinaryFunction:
    base: dict[str, Any] = {
        "address": address,
        "name": None,
        "name_source": "none",
        "size": 4,
        "thunk_of": None,
        "roots": [],
        "address_taken": False,
        "indirect_sites": [],
    }
    return BinaryFunction.model_validate(base | over)


def analysis(
    functions: list[BinaryFunction], edges: list[tuple[str, str]], **over: Any
) -> BinaryAnalysis:
    base: dict[str, Any] = {
        "schema_version": 1,
        "sha256": "ef" * 32,
        "analyzer": "t",
        "status": AnalysisStatus.OK,
        "kind": "userland",
        "elf": None,
        "imports": [],
        "exports": [],
        "functions": functions,
        "edges": [CallEdge(caller=c, callee=t, kind="call") for c, t in edges],
        "stats": {},
        "limits": [],
        "seconds": None,
    }
    return BinaryAnalysis.model_validate(base | over)


# The fixture program's shape: entry -> main -> a -> b; main has one indirect site; d and e
# are address-taken; c is neither called nor address-taken; f is called only from c.
FUNCS = [
    fn("0x10", name="entry", roots=["entry"]),
    fn("0x20", name="main", indirect_sites=["0x24"]),
    fn("0x30", name="a"),
    fn("0x40", name="b"),
    fn("0x50", name="c"),
    fn("0x60", name="d", address_taken=True),
    fn("0x70", name="e", address_taken=True),
    fn("0x80", name="f"),
]
EDGES = [
    ("0x10", "0x20"),
    ("0x20", "0x30"),
    ("0x30", "0x40"),
    ("0x50", "0x80"),
    ("0x20", "import:printf"),
]


def test_direct_and_indirect_reachability() -> None:
    r = reachable(analysis(FUNCS, EDGES))
    assert r.decided
    assert r.reachable == {"0x10", "0x20", "0x30", "0x40", "0x60", "0x70"}
    assert r.unreachable == {"0x50", "0x80"}
    assert r.via_indirect == {"0x60", "0x70"}


def test_no_indirect_site_or_import_call_keeps_address_taken_out() -> None:
    funcs = [f if f.address != "0x20" else fn("0x20", name="main") for f in FUNCS]
    edges = [e for e in EDGES if not e[1].startswith("import:")]
    r = reachable(analysis(funcs, edges))
    assert r.reachable == {"0x10", "0x20", "0x30", "0x40"}
    assert {"0x60", "0x70"} <= r.unreachable


def test_import_calls_may_call_back() -> None:
    """Library code can call any pointer it was given (__libc_start_main(main), qsort): a
    reachable call to an import opens the address-taken set like an indirect site."""
    funcs = [f if f.address != "0x20" else fn("0x20", name="main") for f in FUNCS]
    r = reachable(analysis(funcs, EDGES))  # main calls printf, has no indirect site
    assert r.via_indirect == {"0x60", "0x70"}
    assert r.unreachable == {"0x50", "0x80"}


def test_address_taken_functions_are_followed() -> None:
    """A function reached through the over-approximation contributes its own calls."""
    funcs = [*FUNCS[:-1], fn("0x80", name="f")]
    r = reachable(analysis(funcs, [*EDGES, ("0x60", "0x80")]))
    assert "0x80" in r.reachable and "0x80" in r.via_indirect


def test_explicit_roots() -> None:
    r = reachable(analysis(FUNCS, EDGES), roots=["0x50"])
    assert r.reachable == {"0x50", "0x80"}


def test_undecided_analyses_reach_everything() -> None:
    for over in (
        {"status": AnalysisStatus.TIMEOUT},
        {"status": AnalysisStatus.FAILED},
        {"kind": "kernel_module"},
    ):
        r = reachable(analysis(FUNCS, EDGES, **over))
        assert not r.decided
        assert r.reachable == {f.address for f in FUNCS} and not r.unreachable


def test_dot() -> None:
    text = dot(analysis(FUNCS, EDGES))
    assert text.startswith('digraph "efefefefefefefef" {')
    assert '"0x50" [label="c" color=grey fontcolor=grey];' in text
    assert '"0x20" -> "import:printf";' in text
    assert '"import:printf" [label="printf" shape=box];' in text
