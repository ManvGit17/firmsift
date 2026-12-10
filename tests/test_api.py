"""The intake API against a real Postgres (throw-away schema). No Docker needed."""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Callable
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from firmsift.config import Settings
from firmsift.identify.cyclonedx import validate
from firmsift.identify.stage import build
from firmsift.intake.api import create_app
from firmsift.intake.store import IntakeError
from firmsift.schemas import IdentifyOutput, JobSource, JobStatus
from firmsift.store import jobs
from firmsift.store.db import Conn
from firmsift.unpack import worker

pytestmark = pytest.mark.db

DATA = b"pretend firmware" * 100
SHA = hashlib.sha256(DATA).hexdigest()
URL = "https://downloads.openwrt.org/releases/x.bin"


def test_healthz(client: TestClient) -> None:
    assert client.get("/healthz").json() == {"status": "ok"}


def test_upload_creates_queued_job(client: TestClient, settings: Settings) -> None:
    r = client.post("/jobs", files={"file": ("router.bin", DATA)})
    assert r.status_code == 201, r.text
    job = r.json()
    assert job["status"] == "queued"
    assert job["source"] == "upload"
    assert job["sha256"] == SHA
    assert job["size"] == len(DATA)
    assert job["original_name"] == "router.bin"
    assert (settings.store_dir / SHA).read_bytes() == DATA
    assert client.get(f"/jobs/{job['id']}").json()["id"] == job["id"]
    assert [j["id"] for j in client.get("/jobs").json()] == [job["id"]]


def test_upload_with_matching_sha(client: TestClient) -> None:
    r = client.post("/jobs", files={"file": ("a.bin", DATA)}, data={"sha256": SHA.upper()})
    assert r.status_code == 201, r.text


def test_url_job(client: TestClient) -> None:
    r = client.post("/jobs", data={"url": URL, "sha256": SHA})
    assert r.status_code == 201, r.text
    job = r.json()
    assert (job["source"], job["url"], job["size"]) == ("url", URL, None)


@pytest.mark.parametrize(
    ("files", "data", "status", "detail"),
    [
        ({}, {}, 400, "exactly one"),
        ({"file": ("a.bin", DATA)}, {"url": URL, "sha256": SHA}, 400, "exactly one"),
        ({"file": ("a.bin", b"")}, {}, 400, "empty"),
        ({"file": ("a.bin", DATA)}, {"sha256": "0" * 64}, 422, "mismatch"),
        ({"file": ("a.bin", DATA)}, {"sha256": "xyz"}, 400, "64 hex"),
        ({}, {"url": URL}, 400, "required"),
        ({}, {"url": "http://downloads.openwrt.org/x.bin", "sha256": SHA}, 400, "https"),
        ({}, {"url": "https://10.0.0.1/x.bin", "sha256": SHA}, 400, "allowlist"),
    ],
)
def test_rejections_are_clean(
    client: TestClient,
    files: dict[str, tuple[str, bytes]],
    data: dict[str, str],
    status: int,
    detail: str,
) -> None:
    r = client.post("/jobs", files=files, data=data)
    assert r.status_code == status, r.text
    assert detail in r.json()["detail"]
    assert client.get("/jobs").json() == []


@pytest.mark.parametrize("size", [2048, 3 << 20])  # caught while copying / by Content-Length
def test_oversized_upload(
    settings: Settings, conn_factory: Callable[[], Conn], conn: Conn, size: int
) -> None:
    small = create_app(replace(settings, max_image_bytes=1024), conn_factory)
    with TestClient(small) as c:
        r = c.post("/jobs", files={"file": ("big.bin", b"\0" * size)})
        assert r.status_code == 413, r.text
        assert c.get("/jobs").json() == []
    assert not settings.store_dir.exists() or list(settings.store_dir.iterdir()) == []


def test_unknown_job_is_404(client: TestClient) -> None:
    missing = uuid.uuid4()
    assert client.get(f"/jobs/{missing}").status_code == 404
    assert client.get(f"/jobs/{missing}/files").status_code == 404
    assert client.get("/jobs/not-a-uuid").status_code == 422


def test_queue_claims_oldest_once(conn: Conn) -> None:
    first = jobs.create_job(conn, source=JobSource.UPLOAD, sha256=SHA, size=1)
    second = jobs.create_job(conn, source=JobSource.UPLOAD, sha256=SHA, size=1)
    claimed = jobs.claim_next(conn)
    assert claimed is not None
    assert claimed.id == first.id
    assert claimed.status is JobStatus.UNPACKING
    again = jobs.claim_next(conn)
    assert again is not None
    assert again.id == second.id
    assert jobs.claim_next(conn) is None


def test_abandoned_jobs_fail_on_worker_start(conn: Conn) -> None:
    job = jobs.create_job(conn, source=JobSource.UPLOAD, sha256=SHA, size=1)
    jobs.claim_next(conn)
    assert jobs.fail_abandoned(conn) == 1
    done = jobs.get_job(conn, job.id)
    assert done is not None
    assert (done.status, done.error_code) == (JobStatus.FAILED, "worker_restarted")


def test_missing_image_fails_cleanly(conn: Conn, settings: Settings) -> None:
    job = jobs.create_job(conn, source=JobSource.UPLOAD, sha256=SHA, size=1)
    assert worker.run_once(conn, settings) is JobStatus.FAILED
    done = jobs.get_job(conn, job.id)
    assert done is not None
    assert done.error_code == "image_missing"


def test_url_hash_mismatch_fails_cleanly(
    conn: Conn, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake_fetch(*args: object, **kwargs: object) -> None:
        raise IntakeError(422, "SHA-256 mismatch: got 1..., expected 2...")

    monkeypatch.setattr(worker, "fetch_url", fake_fetch)
    job = jobs.create_job(conn, source=JobSource.URL, sha256=SHA, size=None, url=URL)
    assert worker.run_once(conn, settings) is JobStatus.FAILED
    done = jobs.get_job(conn, job.id)
    assert done is not None
    assert (done.error_code, done.status) == ("hash_mismatch", JobStatus.FAILED)
    assert done.error is not None
    assert "mismatch" in done.error


def test_nul_bytes_are_scrubbed(conn: Conn) -> None:
    job = jobs.create_job(
        conn, source=JobSource.UPLOAD, sha256=SHA, size=1, original_name="a\x00b.bin"
    )
    assert job.original_name == "a\\x00b.bin"
    jobs.finish_failed(conn, job.id, "x", "bad\x00message", {"k\x00": ["v\x00"]})
    done = jobs.get_job(conn, job.id)
    assert done is not None
    assert done.summary == {"k\\x00": ["v\\x00"]}


# --- Identification: components and the SBOM ---------------------------------------------------


def _evidence(version: str = "2.80-16.3") -> IdentifyOutput:
    return IdentifyOutput.model_validate(
        {
            "version": 1,
            "rootfs": [
                {
                    "path": "fs",
                    "os_release": {"ID": "openwrt", "VERSION_ID": "19.07.10"},
                    "openwrt_release": None,
                    "package_manager": "opkg",
                    "apk_db": False,
                    "packages": [
                        {
                            "manager": "opkg",
                            "name": name,
                            "version": ver,
                            "architecture": "mips_24kc",
                            "source": f"package/x/{name}",
                            "source_name": name,
                            "license": None,
                            "cpe_id": None,
                            "provides": [],
                            "files": [f"usr/sbin/{name}"],
                            "files_truncated": False,
                        }
                        for name, ver in (("dnsmasq", version), ("uhttpd\x00x", "1.0-1"))
                    ],
                    "module_dirs": [],
                    "notes": [],
                }
            ],
            "signatures": [],
            "scanned": {"files": 0, "bytes": 0, "skipped_large": 0, "truncated": False},
        }
    )


def _finished_job(conn: Conn) -> uuid.UUID:
    job = jobs.create_job(conn, source=JobSource.UPLOAD, sha256=SHA, size=len(DATA))
    claimed = jobs.claim(conn, job.id)
    assert claimed is not None
    ident = build(claimed, _evidence(), [])
    jobs.finish_ok(conn, job.id, {"identify": ident.summary}, [], ident.components, ident.sbom)
    return job.id


def test_components_and_sbom(client: TestClient, conn: Conn) -> None:
    job_id = _finished_job(conn)
    page = client.get(f"/jobs/{job_id}/components").json()
    by_name = {c["name"]: c for c in page["items"]}
    assert page["total"] == 3  # openwrt, dnsmasq, the unmapped one
    dns = by_name["dnsmasq"]
    assert dns["version"] == "2.80"
    assert dns["cpe"] == "cpe:2.3:a:thekelleys:dnsmasq:2.80:*:*:*:*:*:*:*"
    assert dns["cpe_source"] == "catalog"
    assert dns["confidence"] == 0.9
    assert dns["files"] == ["usr/sbin/dnsmasq"]
    assert dns["methods"][0]["technique"] == "manifest-analysis"
    assert "uhttpd\\x00x" in by_name  # NUL from firmware is escaped before storage

    mapped = client.get(f"/jobs/{job_id}/components", params={"with_cpe": True}).json()
    assert {c["name"] for c in mapped["items"]} == {"openwrt", "dnsmasq"}
    unmapped = client.get(f"/jobs/{job_id}/components", params={"with_cpe": False}).json()
    assert unmapped["total"] == 1

    r = client.get(f"/jobs/{job_id}/sbom")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/vnd.cyclonedx+json")
    sbom = r.json()
    assert sbom["specVersion"] == "1.6"
    validate(r.text)


def test_sbom_not_ready_or_unknown(client: TestClient, conn: Conn) -> None:
    job = jobs.create_job(conn, source=JobSource.UPLOAD, sha256=SHA, size=len(DATA))
    r = client.get(f"/jobs/{job.id}/sbom")
    assert r.status_code == 409
    assert "queued" in r.json()["detail"]
    assert client.get(f"/jobs/{uuid.uuid4()}/sbom").status_code == 404
    assert client.get(f"/jobs/{uuid.uuid4()}/components").status_code == 404
    assert client.get(f"/jobs/{job.id}/components").json()["total"] == 0


def test_replace_identification(conn: Conn) -> None:
    job_id = _finished_job(conn)
    job = jobs.get_job(conn, job_id)
    assert job is not None
    ident = build(job, _evidence("2.81-1"), [])
    jobs.replace_identification(conn, job_id, ident.components, ident.sbom, {"marker": 1})
    items = {c.name: c for c in jobs.list_components(conn, job_id).items}
    assert items["dnsmasq"].version == "2.81"
    refreshed = jobs.get_job(conn, job_id)
    assert refreshed is not None
    assert refreshed.summary["identify"] == {"marker": 1}
    sbom = jobs.get_sbom(conn, job_id)
    assert sbom is not None
    assert any(c["version"] == "2.81" for c in sbom["components"])


def test_claim_is_specific_and_once(conn: Conn) -> None:
    a = jobs.create_job(conn, source=JobSource.UPLOAD, sha256=SHA, size=1)
    b = jobs.create_job(conn, source=JobSource.UPLOAD, sha256=SHA, size=1)
    claimed = jobs.claim(conn, b.id)
    assert claimed is not None
    assert claimed.status is JobStatus.UNPACKING
    assert jobs.claim(conn, b.id) is None
    nxt = jobs.claim_next(conn)
    assert nxt is not None
    assert nxt.id == a.id
