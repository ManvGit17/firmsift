"""End to end: submit through the API, run the worker (sandboxed unblob + walker), read back.

Needs Postgres, Docker with the pinned unblob image, and the Phase 0 sample image
(``make fetch-sample``).
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from firmsift.config import Settings
from firmsift.schemas import JobStatus
from firmsift.store.db import Conn
from firmsift.unpack import worker
from firmsift.unpack.unblob import volume_name

pytestmark = [pytest.mark.db, pytest.mark.docker, pytest.mark.usefixtures("job_volumes")]

SAMPLE_SHA256 = "2631b76f02d610607f9f37b4d005640280234c9f9bfea510c214da8d82cb2460"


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
    assert volume_exists(volume_name(job["id"]))  # kept for the next phases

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

    # Cross-check with Phase 0's independent count of the same extraction (docs/prior-art.md):
    # 864 regular files, 143 of them ELF.
    counts = summary["counts"]
    assert summary["files"] - counts["symlink"] == 864
    assert counts["binary"] + counts["library"] + counts["kernel_module"] == 143

    by_kind = client.get(f"/jobs/{job['id']}/files", params={"kind": "binary"}).json()
    assert by_kind["total"] == summary["counts"]["binary"]
    assert {f["kind"] for f in by_kind["items"]} == {"binary"}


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
