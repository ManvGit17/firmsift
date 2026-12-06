"""Shared fixtures.

Integration tests need Postgres (``make up``) and/or Docker with the pinned unblob image.
Locally they skip when those are missing; with ``FIRMSIFT_REQUIRE_INTEGRATION=1`` (set in
CI) a missing dependency is a failure, so CI can't go green by skipping.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Callable, Iterator
from dataclasses import replace
from pathlib import Path
from typing import NoReturn

import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg import sql

from firmsift.config import Settings
from firmsift.corpus import DEFAULT_CORPUS, data_dir, load_corpus
from firmsift.intake.api import create_app
from firmsift.store.db import Conn, connect, migrate
from firmsift.unpack.sandbox import docker_available, image_present, volume_remove

REQUIRE_INTEGRATION = os.environ.get("FIRMSIFT_REQUIRE_INTEGRATION") == "1"
SAMPLE_NAME = "openwrt-19.07.10-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin"
NEWER_NAME = "openwrt-24.10.8-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin"


def unavailable(reason: str) -> NoReturn:
    if REQUIRE_INTEGRATION:
        pytest.fail(f"{reason} (FIRMSIFT_REQUIRE_INTEGRATION=1)")
    pytest.skip(reason)


@pytest.fixture(scope="session")
def db_url() -> str:
    url = Settings().database_url
    try:
        psycopg.connect(url, connect_timeout=3).close()
    except psycopg.OperationalError as exc:
        unavailable(f"Postgres not reachable; run `make up` ({str(exc).strip()[:120]})")
    return url


@pytest.fixture(scope="session")
def db_schema(db_url: str) -> Iterator[str]:
    """A throw-away schema with all migrations applied; dev data is never touched."""
    name = f"test_{uuid.uuid4().hex[:12]}"
    with psycopg.connect(db_url, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(name)))
    try:
        with connect(db_url, name) as conn:
            migrate(conn)
        yield name
    finally:
        with psycopg.connect(db_url, autocommit=True) as admin:
            admin.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(name)))


@pytest.fixture
def conn_factory(db_url: str, db_schema: str) -> Callable[[], Conn]:
    return lambda: connect(db_url, db_schema)


@pytest.fixture
def conn(conn_factory: Callable[[], Conn]) -> Iterator[Conn]:
    c = conn_factory()
    c.execute("TRUNCATE jobs CASCADE")
    c.commit()
    yield c
    c.close()


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    # Binary analysis is off in the fast settings; the ghidra-marked tests turn it on.
    return replace(
        Settings(),
        data_dir=tmp_path / "data",
        max_image_bytes=64 << 20,
        analyze_mode="off",
        filter_mode="off",
    )


@pytest.fixture
def client(
    settings: Settings, conn_factory: Callable[[], Conn], conn: Conn
) -> Iterator[TestClient]:
    with TestClient(create_app(settings, conn_factory)) as c:
        yield c


@pytest.fixture(scope="session")
def unblob_image() -> str:
    if not docker_available():
        unavailable("Docker is not available")
    image = Settings().unblob_image
    if not image_present(image):
        unavailable(f"{image} is not pulled; run `docker pull {image}`")
    return image


@pytest.fixture
def job_volumes(conn: Conn) -> Iterator[None]:
    """Remove every job volume a test created, whatever the outcome."""
    yield
    from firmsift.unpack.unblob import volume_name  # noqa: PLC0415

    for row in conn.execute("SELECT id FROM jobs"):
        volume_remove(volume_name(row["id"]))


def corpus_image(name: str) -> Path:
    (entry,) = [i for i in load_corpus(DEFAULT_CORPUS) if i.name == name]
    path = data_dir() / entry.name
    if not path.is_file():
        unavailable(f"corpus image missing; run `make fetch-corpus` ({path})")
    return path


@pytest.fixture(scope="session")
def sample_image() -> Path:
    return corpus_image(SAMPLE_NAME)


@pytest.fixture(scope="session")
def newer_image() -> Path:
    """The same device on OpenWrt 24.10.8: newer version scheme and CPE-ID control fields."""
    return corpus_image(NEWER_NAME)
