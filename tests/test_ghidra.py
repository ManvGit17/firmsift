"""Binary analysis end to end on the hand-checked fixtures (real Ghidra image), the cache,
and the API. See tests/fixtures/binaries/README.md for what the fixtures contain."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from conftest import unavailable
from fastapi.testclient import TestClient

from firmsift.binary import stage
from firmsift.binary.callgraph import reachable
from firmsift.binary.stage import Analyzers, Outcome, Target
from firmsift.config import Settings
from firmsift.schemas import (
    AnalysisStatus,
    BinaryAnalysis,
    Component,
    FileKind,
    JobFile,
    JobSource,
)
from firmsift.store import binaries, jobs
from firmsift.store.db import Conn
from firmsift.unpack.sandbox import Mount, docker_available, image_present

FIXTURES = Path(__file__).parent / "fixtures" / "binaries"
EXPECTED = json.loads((FIXTURES / "expected.json").read_text())


def sha(name: str) -> str:
    return hashlib.sha256((FIXTURES / name).read_bytes()).hexdigest()


@pytest.fixture(scope="session")
def ghidra_ready() -> Settings:
    settings = Settings()
    if not docker_available():
        unavailable("Docker is not available")
    for image in (settings.ghidra_image, settings.unblob_image):
        if not image_present(image):
            unavailable(f"{image} is missing; run `make build-ghidra` / `make pull-unblob`")
    return settings


def run_fixtures(settings: Settings) -> dict[str, BinaryAnalysis]:
    names = [n for group in ("callgraph", "libcg") for n in EXPECTED[group]["variants"]]
    targets = [
        Target(sha(n), n, FileKind.LIBRARY if n.startswith("lib") else FileKind.BINARY)
        for n in names
    ]
    outcome = stage.analyze_uncached(
        Mount("bind", str(FIXTURES), "/fx", readonly=True),
        "/fx",
        targets,
        settings,
        stage.analyzer_ids(settings),
        {"firmsift.test": "1"},
    )
    assert outcome.summary["ghidra_exit"] == "ok", outcome.summary
    return dict(zip(names, outcome.analyses, strict=True))


@pytest.fixture(scope="module")
def fixture_runs(
    ghidra_ready: Settings,
) -> tuple[dict[str, BinaryAnalysis], dict[str, BinaryAnalysis]]:
    return run_fixtures(ghidra_ready), run_fixtures(ghidra_ready)


@pytest.mark.ghidra
@pytest.mark.parametrize("group", ["callgraph", "libcg"])
def test_fixtures_match_hand_written_truth(
    fixture_runs: tuple[dict[str, BinaryAnalysis], dict[str, BinaryAnalysis]], group: str
) -> None:
    truth = EXPECTED[group]
    addr = truth["functions"]
    for name in truth["variants"]:
        a = fixture_runs[0][name]
        assert a.status is AnalysisStatus.OK, a.limits
        assert a.sha256 == sha(name)
        assert a.imports == truth["imports"] and a.exports == truth["exports"]
        assert not any("imports differ" in line for line in a.limits), a.limits
        stripped = "sstripped" in name
        assert ("no section headers: dynamic symbols only" in a.limits) is stripped

        by = {f.address: f for f in a.functions}
        edges = {(e.caller, e.callee) for e in a.edges}
        for caller, callee in truth["calls"]:
            assert (addr[caller], addr[callee]) in edges, (name, caller, callee)
        for caller, imports in truth["import_calls"].items():
            assert {c for f, c in edges if f == addr[caller] and c.startswith("import:")} == {
                f"import:{i}" for i in imports
            }
        for fname, a_ in addr.items():
            if fname == "c" and stripped:
                continue  # never referenced: Ghidra doesn't even find it without symbols
            f = by[a_]
            assert len(f.indirect_sites) == truth["indirect_sites"].get(fname, 0), (name, fname)
            assert f.address_taken is (fname in truth["address_taken"]), (name, fname)
            if not stripped or fname in truth["exports"]:
                assert f.name == fname

        reach = reachable(a)
        assert reach.decided
        assert {addr[n] for n in truth["reachable"]} <= reach.reachable
        assert not {addr[n] for n in truth["unreachable"]} & reach.reachable


@pytest.mark.ghidra
def test_fixture_runs_are_deterministic(
    fixture_runs: tuple[dict[str, BinaryAnalysis], dict[str, BinaryAnalysis]],
) -> None:
    first, second = fixture_runs
    for name in first:
        a, b = first[name].model_dump(), second[name].model_dump()
        a.pop("seconds"), b.pop("seconds")
        assert a == b, name


# --- cache (Postgres only: the analyser is replaced by a counter) ---------------------------


def fake_analysis(t: Target, analyzer: str) -> BinaryAnalysis:
    return BinaryAnalysis(
        schema_version=1,
        sha256=t.sha256,
        analyzer=analyzer,
        status=AnalysisStatus.OK,
        kind="kernel_module" if t.kind is FileKind.KERNEL_MODULE else "userland",
        elf=None,
        imports=[],
        exports=[],
        functions=[],
        edges=[],
        stats={"functions": 0},
        limits=[],
        seconds=1.0,
    )


@pytest.mark.db
def test_cache_reuses_results_until_the_analyser_changes(
    conn: Conn, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    conn.execute("DELETE FROM binary_analyses")
    conn.commit()
    calls: list[list[str]] = []
    ids = {"current": Analyzers("ghidra-a", "elfscan-a")}

    def fake_uncached(
        mount: Mount,
        root: str,
        targets: Sequence[Target],
        s: Settings,
        analyzers: Analyzers,
        labels: Any,
        run_id: str | None = None,
    ) -> Outcome:
        calls.append([t.path for t in targets])
        return Outcome([fake_analysis(t, analyzers.for_kind(t.kind)) for t in targets])

    monkeypatch.setattr(stage, "analyze_uncached", fake_uncached)
    monkeypatch.setattr(stage, "analyzer_ids", lambda s: ids["current"])
    targets = [
        Target("1" * 64, "bin/x", FileKind.BINARY),
        Target("2" * 64, "lib/m.ko", FileKind.KERNEL_MODULE),
    ]
    mount = Mount("bind", "/nonexistent", "/fx")
    first = stage.analyze_files(conn, mount, "/fx", targets, settings, {})
    assert calls == [["bin/x", "lib/m.ko"]] and first["cached"] == 0
    second = stage.analyze_files(conn, mount, "/fx", targets, settings, {})
    assert calls == [["bin/x", "lib/m.ko"]], "second run must come from the cache"
    assert second["cached"] == 2 and "analysed" not in second
    stored = binaries.get(conn, "1" * 64, "ghidra-a")
    assert stored is not None and stored.stats == {"functions": 0}

    ids["current"] = Analyzers("ghidra-b", "elfscan-a")  # e.g. a rebuilt Ghidra image
    third = stage.analyze_files(conn, mount, "/fx", targets, settings, {})
    assert calls[-1] == ["bin/x"] and third["cached"] == 1
    latest = binaries.latest(conn, "1" * 64)
    assert latest is not None and latest.analyzer == "ghidra-b"


def component(name: str, paths: list[str]) -> Component:
    return Component.model_validate(
        {
            "bom_ref": f"{name}@1",
            "name": name,
            "version": "1",
            "version_kind": "release",
            "type": "application",
            "cpe": None,
            "cpe_source": "none",
            "purl": None,
            "confidence": 1,
            "methods": [],
            "packages": [],
            "files": paths,
            "properties": {},
        }
    )


def test_select_targets() -> None:
    def jf(path: str, kind: FileKind, digest: str | None) -> JobFile:
        return JobFile(
            path=f"x_extract/{path}",
            rootfs="x_extract",
            rootfs_path=path,
            kind=kind,
            size=1,
            mode=0o755,
            sha256=digest,
            link_target=None,
            flags=[],
            detail=None,
        )

    files = [
        jf("bin/busybox", FileKind.BINARY, "a" * 64),
        jf("bin/ash", FileKind.SYMLINK, None),
        jf("sbin/copy-of-busybox", FileKind.BINARY, "a" * 64),
        jf("lib/libc.so", FileKind.LIBRARY, "b" * 64),
        jf("etc/config", FileKind.CONFIG, "c" * 64),
    ]

    comps = [
        component("busybox", ["bin/busybox", "bin/ash", "sbin/copy-of-busybox"]),
        component("musl", ["lib/libc.so"]),
    ]
    hit = [
        {"bom_ref": "busybox@1", "match_kind": "in_range"},
        {"bom_ref": "musl@1", "match_kind": "all_versions"},
    ]
    matches: Any = [type("M", (), m)() for m in hit]
    matched = stage.select_targets(files, comps, matches, "matched")
    assert [(t.path, t.components) for t in matched] == [("x_extract/bin/busybox", ("busybox",))]
    assert [t.path for t in stage.select_targets(files, comps, matches, "all")] == [
        "x_extract/bin/busybox",
        "x_extract/lib/libc.so",
    ]
    assert stage.select_targets(files, comps, matches, "off") == []


# --- API ----------------------------------------------------------------------------------


@pytest.mark.db
def test_binary_endpoints(client: TestClient, conn: Conn, settings: Settings) -> None:
    conn.execute("DELETE FROM binary_analyses")
    conn.commit()
    job = jobs.create_job(conn, source=JobSource.UPLOAD, sha256="f" * 64, size=1)
    files = [
        JobFile(
            path="r/bin/x",
            rootfs="r",
            rootfs_path="bin/x",
            kind=FileKind.BINARY,
            size=1,
            mode=0o755,
            sha256="1" * 64,
            link_target=None,
            flags=[],
            detail=None,
        ),
        JobFile(
            path="r/bin/y",
            rootfs="r",
            rootfs_path="bin/y",
            kind=FileKind.BINARY,
            size=1,
            mode=0o755,
            sha256="2" * 64,
            link_target=None,
            flags=[],
            detail=None,
        ),
    ]
    comp = component("x", ["bin/x"])
    jobs.finish_ok(conn, job.id, {"analysis": {"mode": "matched", "selected": 1}}, files, [comp])
    binaries.put(conn, fake_analysis(Target("1" * 64, "r/bin/x", FileKind.BINARY), "ghidra-a"))

    page = client.get(f"/jobs/{job.id}/binaries").json()
    assert page["total"] == 1 and page["summary"] == {"mode": "matched", "selected": 1}
    item = page["items"][0]
    assert (item["rootfs_path"], item["components"], item["status"]) == ("bin/x", ["x"], "ok")
    full = client.get(f"/binaries/{'1' * 64}")
    assert full.status_code == 200 and full.json()["analyzer"] == "ghidra-a"
    assert client.get(f"/binaries/{'2' * 64}").status_code == 404
    assert client.get("/binaries/not-a-hash").status_code == 422
    assert client.get(f"/jobs/{'0' * 8}-0000-0000-0000-{'0' * 12}/binaries").status_code == 404
