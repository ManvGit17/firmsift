"""The filter stage's pure parts: pairing, dispatch, summaries, the filtered CSV rows."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from test_kernel_tier import tier
from test_userland_tiers import BB, ctx

from firmsift.config import Settings
from firmsift.reachability import refdata, stage
from firmsift.reachability.stage import Inputs, decide, summarise, version_pairs
from firmsift.schemas import Component, CveMatch, Job, MatchKind


def component(name: str, methods: tuple[str, ...] = ()) -> Component:
    return Component.model_validate(
        BB.model_dump()
        | {
            "bom_ref": f"{name}@1",
            "name": name,
            "methods": [
                {"technique": "binary-analysis", "confidence": 0.9, "value": m} for m in methods
            ],
        }
    )


def match(comp: Component, cve: str, kind: MatchKind = MatchKind.IN_RANGE) -> CveMatch:
    return CveMatch(
        bom_ref=comp.bom_ref,
        component=comp.name,
        version="1",
        cve_id=cve,
        match_kind=kind,
        criteria="cpe:2.3:a:x:y:*:*:*:*:*:*:*:*",
        version_range="<2",
        platform_assumed=False,
        cvss_score=7.5,
        severity="HIGH",
        cvss_version="3.1",
        published="2021-01-01",
        snapshot_id="20260101T000000Z",
    )


LINUX = component("linux", ("4.14.275: 'Linux version 4.14.275 ' in image_extract/k/lzma",))
BUSYBOX = BB


def test_version_pairs_keep_only_version_evidence() -> None:
    matches = [
        match(LINUX, "CVE-1"),
        match(LINUX, "CVE-1"),  # the same pair from a second NVD criterion
        match(BUSYBOX, "CVE-2", MatchKind.EXACT),
        match(BUSYBOX, "CVE-3", MatchKind.VERSION_UNKNOWN),
    ]
    pairs = version_pairs([LINUX, BUSYBOX], matches)
    assert [(c.name, cve) for c, cve in pairs] == [("busybox", "CVE-2"), ("linux", "CVE-1")]


def test_decide_dispatches_by_component(tmp_path: Path) -> None:
    patch = tmp_path / "p.patch"
    patch.write_text(
        "--- a/editors/awk.c\n+++ b/editors/awk.c\n@@ -1,2 +1,2 @@ static int f(void)\n-a\n+b\n"
    )
    url = "https://git.busybox.net/busybox/patch/?id=" + "a" * 40
    inputs = Inputs(
        kernel=tier(),
        vulns={"CVE-K": {"files": ["fs/ext4/acl.c"], "versions": []}},
        userland=ctx(),
        references={"CVE-U": [url]},
        patches={url: {"file": patch.name}},
        patch_dir=tmp_path,
    )
    verdicts = decide([(LINUX, "CVE-K"), (BUSYBOX, "CVE-U"), (BUSYBOX, "CVE-N")], inputs)
    by_cve = {v.cve_id: v for v in verdicts}
    assert by_cve["CVE-K"].verdict == "not_built" and by_cve["CVE-K"].fix_source == "kernel_files"
    assert by_cve["CVE-U"].verdict == "absent" and by_cve["CVE-U"].fix_source == "fix_diff"
    assert by_cve["CVE-N"].verdict == "undecided" and by_cve["CVE-N"].fix_source == "none"
    assert {v.filter_version for v in verdicts} == {stage.FILTER_VERSION}

    s = summarise(verdicts, ["a limit"])
    assert (s["pairs"], s["downgraded"], s["kept"], s["downgraded_share"]) == (3, 2, 1, 0.6667)
    assert s["verdicts"] == {"absent": 1, "not_built": 1, "undecided": 1}
    assert s["tiers"] == {"1": 1, "2": 1} and s["confidence"] == {"high": 2}
    assert s["components"]["busybox"] == {"absent": 1, "undecided": 1}
    assert s["limits"] == ["a limit"]

    rows = stage.filtered_rows(
        [match(LINUX, "CVE-K"), match(BUSYBOX, "CVE-N"), match(BUSYBOX, "CVE-X")], verdicts
    )
    by_row = {r["cve"]: r for r in rows}
    assert by_row["CVE-K"]["kept"] == "false" and by_row["CVE-K"]["tier"] == "1"
    assert "fs/ext4/acl.c" in by_row["CVE-K"]["why"]
    assert by_row["CVE-N"]["kept"] == "true" and "no fix data" in by_row["CVE-N"]["why"]
    assert by_row["CVE-X"]["verdict"] == "" and by_row["CVE-X"]["kept"] == "true"


def test_one_bad_record_leaves_only_its_pair_undecided() -> None:
    inputs = Inputs(kernel=tier(), vulns={"CVE-BAD": {"files": 7}}, userland=ctx())
    (v,) = decide([(LINUX, "CVE-BAD")], inputs)
    assert v.verdict == "undecided" and "filter error" in v.evidence["reason"]


def test_kernel_blob_from_the_banner_method() -> None:
    assert stage.kernel_blob([BUSYBOX, LINUX]) == "image_extract/k/lzma"
    assert stage.kernel_blob([component("linux", ("opkg package kernel 4.14",))]) is None


def test_missing_reference_data_is_a_limit(tmp_path: Path) -> None:
    want = refdata.Want("19.07.10", "ath79/generic", "4.14.275", frozenset({"CVE-U"}))
    ref = stage.load_refdata(tmp_path, want, kernel=True)
    assert ref.owrt is None and ref.vulns == {}
    text = " ".join(ref.limits)
    assert "OpenWrt 19.07.10" in text and "vulns.git" in text and "NVD references" in text
    # A stale index is not used.
    path = refdata.openwrt_index_path(tmp_path, "19.07.10")
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"index_version": 0}))
    assert "stale" in " ".join(stage.load_refdata(tmp_path, want, kernel=True).limits)
    no_release = stage.load_refdata(tmp_path, refdata.Want(), kernel=True)
    assert "no OpenWrt release version" in no_release.limits[0]


def _job() -> Job:
    return Job.model_validate(
        {
            "id": uuid4(),
            "status": "filtering",
            "source": "upload",
            "original_name": None,
            "url": None,
            "sha256": "0" * 64,
            "size": 1,
            "error_code": None,
            "error": None,
            "summary": {},
            "created_at": "2026-12-06T00:00:00Z",
            "started_at": None,
            "finished_at": None,
        }
    )


class _Conn:
    rolled_back = False

    def rollback(self) -> None:
        self.rolled_back = True

    def commit(self) -> None:
        pass


def test_run_filter_off_and_on_error(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    matches = [match(BUSYBOX, "CVE-2")]
    conn: Any = _Conn()
    off = stage.run_filter(conn, _job(), [], [BUSYBOX], matches, settings)
    assert off.verdicts == [] and off.summary == {"mode": "off"}

    def boom(*_: Any) -> None:
        raise RuntimeError("sandbox gone")

    monkeypatch.setattr(stage, "filter_job", boom)
    on = replace(settings, filter_mode="on")
    failed = stage.run_filter(conn, _job(), [], [BUSYBOX], matches, on)
    assert [v.verdict for v in failed.verdicts] == ["undecided"]
    assert "sandbox gone" in failed.verdicts[0].evidence["reason"]
    assert "sandbox gone" in failed.summary["limits"][0] and conn.rolled_back
