"""End to end: submit through the API, run the worker (sandboxed unblob, walker and
identification scanner), read back the inventory, components and SBOM.

Needs Postgres, Docker with the pinned unblob image, and the corpus images
(``make fetch-corpus``).
"""

from __future__ import annotations

import csv
import json
import os
import subprocess
from dataclasses import replace
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from nvdfix import config, cpe_match, cve, make_snapshot, node

from firmsift.config import Settings
from firmsift.identify.cyclonedx import validate
from firmsift.schemas import JobStatus
from firmsift.store import jobs
from firmsift.store.db import Conn
from firmsift.unpack import worker
from firmsift.unpack.unblob import volume_name

pytestmark = [pytest.mark.db, pytest.mark.docker, pytest.mark.usefixtures("job_volumes")]

SAMPLE_SHA256 = "2631b76f02d610607f9f37b4d005640280234c9f9bfea510c214da8d82cb2460"
TRUTH = (
    Path(__file__).resolve().parent.parent
    / "eval/groundtruth/sbom-openwrt-19.07.10-archer-c7-v2.csv"
)


def submit(client: TestClient, name: str, data: bytes) -> dict[str, Any]:
    r = client.post("/jobs", files={"file": (name, data)})
    assert r.status_code == 201, r.text
    job: dict[str, Any] = r.json()
    return job


def volume_exists(name: str) -> bool:
    return (
        subprocess.run(
            ["docker", "volume", "inspect", name],
            capture_output=True,
            check=False,
        ).returncode
        == 0
    )


def test_sample_unpacks_and_lists_rootfs(
    client: TestClient, conn: Conn, settings: Settings, unblob_image: str, sample_image: Path
) -> None:
    job = submit(client, sample_image.name, sample_image.read_bytes())
    assert job["sha256"] == SAMPLE_SHA256

    assert worker.run_once(conn, settings) is JobStatus.SUCCEEDED
    done = client.get(f"/jobs/{job['id']}").json()
    assert done["status"] == "succeeded", done
    summary = done["summary"]
    (rootfs,) = summary["rootfs"]
    assert rootfs.endswith("squashfs_v4_le_extract")
    assert summary["unblob"]["chunks"].get("squashfs_v4_le") == 1
    assert summary["sandbox"]["network"] == "none"
    assert summary["memory_peak_bytes"] is None or summary["memory_peak_bytes"] > 0
    assert volume_exists(volume_name(job["id"]))  # kept for the next stages

    page = client.get(
        f"/jobs/{job['id']}/files", params={"rootfs_only": True, "limit": 5000}
    ).json()
    assert page["total"] == len(page["items"])
    files = {f["rootfs_path"]: f for f in page["items"]}

    busybox = files["bin/busybox"]
    assert busybox["kind"] == "binary"
    assert busybox["detail"]["machine"] == "MIPS"
    assert busybox["detail"]["endian"] == "big"
    assert busybox["detail"]["interpreter"] == "/lib/ld-musl-mips-sf.so.1"
    assert files["bin/sh"] == files["bin/sh"] | {"kind": "symlink", "link_target": "busybox"}
    assert files["lib/libc.so"]["kind"] == "library"
    assert files["usr/sbin/dropbear"]["kind"] == "binary"
    assert files["etc/dropbear/dropbear_rsa_host_key"]["kind"] == "cert_key"
    assert files["etc/init.d/dropbear"]["kind"] == "script"
    assert files["etc/config/dropbear"]["kind"] == "config"
    assert any(f["kind"] == "kernel_module" for f in files.values())

    # Cross-check against the independent prior-art count (docs/prior-art.md):
    # 864 regular files, 143 of them ELF.
    counts = summary["counts"]
    assert summary["files"] - counts["symlink"] == 864
    assert counts["binary"] + counts["library"] + counts["kernel_module"] == 143

    by_kind = client.get(f"/jobs/{job['id']}/files", params={"kind": "binary"}).json()
    assert by_kind["total"] == summary["counts"]["binary"]
    assert {f["kind"] for f in by_kind["items"]} == {"binary"}

    assert_handcheck(client, job["id"], summary)

    # No NVD snapshot in this data dir: matching is skipped, and said so (ADR 0006).
    assert summary["cve"]["status"] == "skipped"
    assert any(w.startswith("CVE matching skipped") for w in summary["warnings"])
    assert client.get(f"/jobs/{job['id']}/cves").json()["total"] == 0


def assert_handcheck(client: TestClient, job_id: str, summary: dict[str, Any]) -> None:
    """Identification: the SBOM validates and the hand-checked components are exactly right."""
    r = client.get(f"/jobs/{job_id}/sbom")
    assert r.status_code == 200
    validate(r.text)
    comps = components(client, job_id)
    with TRUTH.open(newline="", encoding="utf-8") as fh:
        truth = list(csv.DictReader(fh))
    assert len(truth) == 10
    for row in truth:
        comp = comps[row["component"]]
        assert comp["version"] == row["version"], row
        part, vendor, product = row["cpe"].split(":")
        assert comp["cpe"].startswith(f"cpe:2.3:{part}:{vendor}:{product}:{row['version']}:"), row
    # Confidence follows the evidence (ADR 0005).
    assert comps["busybox"]["confidence"] == 1.0  # package DB + banner
    assert comps["linux"]["confidence"] == 1.0  # package, module dir, kernel banner
    assert comps["dnsmasq"]["confidence"] == 0.9  # package DB only
    assert comps["hostapd"]["confidence"] == 0.5  # snapshot; version from the banner
    assert comps["hostapd"]["version_kind"] == "snapshot"
    assert "usr/sbin/dnsmasq" in comps["dnsmasq"]["files"]
    ident = summary["identify"]
    assert ident["components"] == len(comps)
    assert ident["unmapped"] == sum(1 for c in comps.values() if c["cpe"] is None)
    assert ident["version_conflicts"] == 0


def components(client: TestClient, job_id: str) -> dict[str, dict[str, Any]]:
    page = client.get(f"/jobs/{job_id}/components", params={"limit": 5000}).json()
    return {c["name"]: c for c in page["items"]}


def test_newer_release_uses_control_cpes(
    client: TestClient, conn: Conn, settings: Settings, unblob_image: str, newer_image: Path
) -> None:
    job = submit(client, newer_image.name, newer_image.read_bytes())
    assert worker.run_once(conn, settings) is JobStatus.SUCCEEDED
    validate(client.get(f"/jobs/{job['id']}/sbom").text)
    comps = components(client, job["id"])
    assert comps["openwrt"]["version"] == "24.10.8"
    expected = {
        "linux": "6.6.144",
        "busybox": "1.36.1",
        "dnsmasq": "2.93",
        "dropbear": "2024.86",
        "musl": "1.2.5",
        "mbedtls": "3.6.6",
        "json-c": "0.18",
        "ppp": "2.5.1",
    }
    for name, version in expected.items():
        assert comps[name]["version"] == version, name
    # 24.10 control files carry CPE-IDs; where the catalog agrees, the firmware's own wins.
    for name in ("linux", "busybox", "dnsmasq", "dropbear", "mbedtls", "json-c", "ppp"):
        assert comps[name]["cpe_source"] == "control", name
    assert comps["musl"]["cpe_source"] == "catalog"  # OpenWrt sets no CPE-ID for libc
    # wpad carries only hostapd's CPE-ID; wpa_supplicant keeps the catalog's and says so.
    wpa = comps["wpa_supplicant"]
    assert (wpa["cpe_source"], wpa["properties"]["firmsift:control-cpe"]) == (
        "catalog",
        "a:w1.fi:hostapd",
    )
    assert (wpa["version"], wpa["version_kind"]) == ("2.12-devel", "devel")


ROUTER = "cpe:2.3:h:tp-link:archer_c7_v2:-:*:*:*:*:*:*:*"
FIXTURE_CVES = [
    # busybox 1.30.1: inside the range, on a platform that is assumed
    cve(
        "CVE-2021-42373",
        config(
            node(
                cpe_match("cpe:2.3:a:busybox:busybox:*:*:*:*:*:*:*:*", versionEndExcluding="1.34.0")
            ),
            node(cpe_match(ROUTER, vulnerable=False)),
            op="AND",
        ),
    ),
    # dnsmasq 2.80: fixed before it, so no match
    cve(
        "CVE-2017-14491",
        config(
            node(
                cpe_match(
                    "cpe:2.3:a:thekelleys:dnsmasq:*:*:*:*:*:*:*:*", versionEndExcluding="2.78"
                )
            )
        ),
        score=9.8,
        severity="CRITICAL",
    ),
    # hostapd 2.9 (from the banner): inside the range
    cve(
        "CVE-2022-23303",
        config(
            node(cpe_match("cpe:2.3:a:w1.fi:hostapd:*:*:*:*:*:*:*:*", versionEndIncluding="2.10"))
        ),
    ),
    # LuCI has no version: reported as version_unknown, never as affected
    cve("CVE-2019-17367", config(node(cpe_match("cpe:2.3:a:openwrt:luci:*:*:*:*:*:*:*:*")))),
]


def test_reidentify_kept_volume(
    client: TestClient, conn: Conn, settings: Settings, unblob_image: str, sample_image: Path
) -> None:
    """identification re-identify, and CVE matching matching against a fixture NVD snapshot."""
    snapshot = make_snapshot(settings.nvd_dir, {2021: FIXTURE_CVES})
    job = submit(client, sample_image.name, sample_image.read_bytes())
    assert worker.run_once(conn, settings) is JobStatus.SUCCEEDED
    job_id = UUID(job["id"])
    cves_before = assert_fixture_cves(client, job["id"], snapshot.id)
    before = jobs.get_sbom(conn, job_id)
    stored = jobs.get_job(conn, job_id)
    assert stored is not None
    summary = worker.reidentify(conn, stored, settings)
    after = jobs.get_sbom(conn, job_id)
    assert before is not None and after is not None
    assert summary["components"] == len(after["components"])
    # Same evidence, same catalog: the same components and serial number.
    assert json.dumps(before["components"], sort_keys=True) == json.dumps(
        after["components"], sort_keys=True
    )
    assert before["serialNumber"] == after["serialNumber"]
    # Re-identification re-matches; re-matching alone gives the same rows again.
    assert assert_fixture_cves(client, job["id"], snapshot.id) == cves_before
    rematched = worker.rematch(conn, stored, settings)
    assert [m.model_dump() for m in rematched.matches] == cves_before


def assert_fixture_cves(client: TestClient, job_id: str, snapshot_id: str) -> list[dict[str, Any]]:
    page = client.get(f"/jobs/{job_id}/cves", params={"limit": 5000}).json()
    assert page["summary"]["status"] == "matched"
    assert page["summary"]["snapshot"] == snapshot_id
    got = {(m["component"], m["cve_id"]): m["match_kind"] for m in page["items"]}
    assert got == {
        ("busybox", "CVE-2021-42373"): "in_range",
        ("hostapd", "CVE-2022-23303"): "in_range",
        ("luci", "CVE-2019-17367"): "version_unknown",
    }
    by_cve = {m["cve_id"]: m for m in page["items"]}
    assert by_cve["CVE-2021-42373"]["platform_assumed"] is True
    assert by_cve["CVE-2021-42373"]["version"] == "1.30.1"
    assert by_cve["CVE-2021-42373"]["version_range"] == "<1.34.0"
    filtered = client.get(f"/jobs/{job_id}/cves", params={"match_kind": "in_range"}).json()
    assert filtered["total"] == 2
    assert client.get(f"/jobs/{job_id}/cves", params={"component": "busybox"}).json()["total"] == 1
    assert client.get(f"/jobs/{job_id}/cves", params={"min_score": 9}).json()["total"] == 0
    items: list[dict[str, Any]] = page["items"]
    return items


def test_filter_stage_without_reference_data(
    client: TestClient, conn: Conn, settings: Settings, unblob_image: str, sample_image: Path
) -> None:
    """The reachability filter: the job passes through `filtering`; with no `make refdata` every
    version-matched pair stays `undecided` (kept) and the summary says why."""
    from firmsift.store import verdicts  # noqa: PLC0415

    settings = replace(settings, filter_mode="on")
    make_snapshot(settings.nvd_dir, {2021: FIXTURE_CVES})
    job = submit(client, sample_image.name, sample_image.read_bytes())
    assert worker.run_once(conn, settings) is JobStatus.SUCCEEDED
    job_id = UUID(job["id"])
    stored = jobs.get_job(conn, job_id)
    assert stored is not None
    summary = stored.summary["filter"]
    assert summary["mode"] == "on" and summary["pairs"] == 2  # the two in_range pairs
    assert summary["verdicts"] == {"undecided": 2} and summary["downgraded"] == 0
    assert any("make refdata" in line for line in summary["limits"])
    # The sandboxed readers ran on the real tree: linkage of every ELF file, BusyBox's applets.
    assert summary["userland"]["applets"] == 118 and summary["userland"]["elf_files"] > 50

    page = client.get(f"/jobs/{job['id']}/cves", params={"limit": 5000}).json()
    assert page["summary"]["filter"]["pairs"] == 2
    got = {m["cve_id"]: m["verdict"] for m in page["items"]}
    assert got == {
        "CVE-2021-42373": "undecided",
        "CVE-2022-23303": "undecided",
        "CVE-2019-17367": None,  # version_unknown: not judged
    }

    def total(**params: Any) -> int:
        n: int = client.get(f"/jobs/{job['id']}/cves", params=params).json()["total"]
        return n

    assert total(kept="true") == 3 and total(kept="false") == 0
    assert total(verdict="undecided") == 2 and total(verdict="not_built") == 0
    assert client.get(f"/jobs/{job['id']}/cves", params={"verdict": "bogus"}).status_code == 422

    again = worker.refilter(conn, stored, settings)
    assert [v.cve_id for v in again.verdicts] == ["CVE-2021-42373", "CVE-2022-23303"]
    (bb,) = verdicts.for_cve(conn, job_id, "CVE-2021-42373")
    assert bb.component == "busybox" and bb.fix_source in ("none", "description")
    # Re-matching drops verdicts that belong to the old matches.
    worker.rematch(conn, stored, settings)
    assert verdicts.all_for_job(conn, job_id) == []


def test_random_junk_fails_cleanly(
    client: TestClient, conn: Conn, settings: Settings, unblob_image: str
) -> None:
    job = submit(client, "junk.bin", os.urandom(64 * 1024))
    assert worker.run_once(conn, settings) is JobStatus.FAILED
    done = client.get(f"/jobs/{job['id']}").json()
    assert done["status"] == "failed"
    assert done["error_code"] == "no_rootfs"
    assert "no root filesystem" in done["error"]
    # unblob 26.11.26 reports a wholly unrecognised file as zero chunks (no UnknownChunkReport).
    assert done["summary"]["unblob"]["chunks"] == {}
    assert "identified 0 chunk(s)" in done["error"]
    assert not volume_exists(volume_name(job["id"]))  # failed jobs free their volume
    assert client.get(f"/jobs/{job['id']}/files").json()["total"] == 0


def test_truncated_image_fails_cleanly(
    client: TestClient, conn: Conn, settings: Settings, unblob_image: str, sample_image: Path
) -> None:
    with sample_image.open("rb") as fh:
        head = fh.read(1 << 20)  # kernel only; the squashfs starts later
    job = submit(client, "truncated.bin", head)
    assert worker.run_once(conn, settings) is JobStatus.FAILED
    done = client.get(f"/jobs/{job['id']}").json()
    assert done["error_code"] == "no_rootfs"
    assert done["summary"]["unblob"]["problem_counts"]  # unblob's warning is kept as evidence


@pytest.mark.ghidra
def test_analysis_stage_on_sample(
    client: TestClient, conn: Conn, settings: Settings, unblob_image: str, sample_image: Path
) -> None:
    """With FIRMSIFT_ANALYZE=matched the job passes through `analyzing`, analyses the
    ELF files of components with version-matched CVEs, and a re-run comes from the cache."""
    from firmsift.unpack.sandbox import image_present  # noqa: PLC0415

    if not image_present(settings.ghidra_image):
        pytest.fail(f"{settings.ghidra_image} is missing; run `make build-ghidra`")
    conn.execute("DELETE FROM binary_analyses")
    conn.commit()
    settings = replace(settings, analyze_mode="matched")
    make_snapshot(settings.nvd_dir, {2021: FIXTURE_CVES})
    job = submit(client, sample_image.name, sample_image.read_bytes())
    assert worker.run_once(conn, settings) is JobStatus.SUCCEEDED
    stored = jobs.get_job(conn, UUID(job["id"]))
    assert stored is not None
    summary = stored.summary["analysis"]
    # busybox and hostapd have in_range CVEs in the fixture snapshot (luci's is
    # version_unknown, so not selected): busybox, and hostapd's wpad binary.
    assert summary["mode"] == "matched" and summary["cached"] == 0
    assert summary["analysed"] == {"ok": summary["selected"]}, summary
    assert not [w for w in stored.summary["warnings"] if "binary analysis" in w]

    page = client.get(f"/jobs/{job['id']}/binaries").json()
    by_path = {i["rootfs_path"]: i for i in page["items"]}
    assert by_path["bin/busybox"]["components"] == ["busybox"]
    assert set(by_path) == {"bin/busybox", "usr/sbin/wpad"}
    assert by_path["usr/sbin/wpad"]["components"] == ["hostapd", "wpa_supplicant"]  # one binary
    busybox = client.get(f"/binaries/{by_path['bin/busybox']['sha256']}").json()
    assert busybox["elf"]["needed"] == ["libgcc_s.so.1", "libc.so"]
    assert busybox["stats"]["functions"] > 1000
    assert len(busybox["imports"]) == 320  # = DT_MIPS_PLTGOT relocations, checked by hand

    again = worker.analyze(conn, stored, settings)
    assert again["cached"] == again["selected"] == summary["selected"]
    assert "analysed" not in again
