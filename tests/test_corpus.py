"""Corpus fetching: verified downloads only, nothing unverified left on disk. No network used."""

import hashlib
import io
from pathlib import Path
from typing import IO

import pytest

from firmsift.corpus import DEFAULT_CORPUS, CorpusError, CorpusImage, fetch, load_corpus, record

PAYLOAD = b"not really firmware" * 100


def make_image(sha256: str | None = None, size: int | None = None) -> CorpusImage:
    return CorpusImage(
        name="sample.bin",
        url="https://example.invalid/sample.bin",
        sha256=sha256 or hashlib.sha256(PAYLOAD).hexdigest(),
        size=len(PAYLOAD) if size is None else size,
        hash_source="test",
        source="test",
        licence="test",
    )


class OpenerStub:
    """Stands in for urlopen so tests never touch the network."""

    def __init__(self, payload: bytes) -> None:
        self.payload = payload
        self.calls: list[str] = []

    def __call__(self, url: str) -> IO[bytes]:
        self.calls.append(url)
        return io.BytesIO(self.payload)


def test_fetch_verifies_and_marks_read_only(tmp_path: Path) -> None:
    image = make_image()
    path = fetch(image, tmp_path, opener=OpenerStub(PAYLOAD))
    assert path.read_bytes() == PAYLOAD
    assert path.stat().st_mode & 0o222 == 0
    assert not (tmp_path / "sample.bin.part").exists()


def test_fetch_rejects_hash_mismatch(tmp_path: Path) -> None:
    image = make_image(sha256="0" * 64)
    with pytest.raises(CorpusError, match="SHA-256 mismatch"):
        fetch(image, tmp_path, opener=OpenerStub(PAYLOAD))
    assert list(tmp_path.iterdir()) == []


def test_fetch_rejects_oversized_download(tmp_path: Path) -> None:
    image = make_image(size=10)
    with pytest.raises(CorpusError, match="exceeds"):
        fetch(image, tmp_path, opener=OpenerStub(PAYLOAD))
    assert list(tmp_path.iterdir()) == []


def test_fetch_reuses_verified_copy(tmp_path: Path) -> None:
    image = make_image()
    fetch(image, tmp_path, opener=OpenerStub(PAYLOAD))
    stub = OpenerStub(PAYLOAD)
    fetch(image, tmp_path, opener=stub)
    assert stub.calls == []


def test_load_corpus_rejects_plain_http(tmp_path: Path) -> None:
    csv_path = tmp_path / "images.csv"
    csv_path.write_text(
        "name,url,sha256,size,hash_source,source,licence\n"
        f"x.bin,http://example.invalid/x.bin,{'a' * 64},1,t,t,t\n",
        encoding="utf-8",
    )
    with pytest.raises(CorpusError, match="https"):
        load_corpus(csv_path)


def test_repo_corpus_is_valid() -> None:
    images = load_corpus(DEFAULT_CORPUS)
    assert images, "eval/corpus/images.csv must list at least one image"
    for i in images:
        if i.url.startswith("https://downloads.openwrt.org/"):
            assert i.hash_source.endswith("/sha256sums")
        else:
            # The planted-bug image: GitHub publishes no checksum, so its hash is TOFU.
            assert i.url.startswith("https://github.com/OWASP/IoTGoat/releases/download/")
            assert i.hash_source.startswith("tofu:")


def test_record_trusts_first_download(tmp_path: Path) -> None:
    url = "https://example.invalid/new.img"
    path, sha256 = record("new.img", url, len(PAYLOAD), tmp_path, [], OpenerStub(PAYLOAD))
    assert sha256 == hashlib.sha256(PAYLOAD).hexdigest()
    assert path.read_bytes() == PAYLOAD
    assert path.stat().st_mode & 0o222 == 0


def test_record_refuses_size_mismatch_and_unknown_file(tmp_path: Path) -> None:
    with pytest.raises(CorpusError, match="expected 9999"):
        record("a.img", "https://example.invalid/a", 9999, tmp_path, [], OpenerStub(PAYLOAD))
    assert list(tmp_path.iterdir()) == []
    (tmp_path / "b.img").write_bytes(b"x")
    with pytest.raises(CorpusError, match="not in the corpus"):
        record("b.img", "https://example.invalid/b", 1, tmp_path, [], OpenerStub(b"x"))


def test_record_verifies_an_image_already_in_the_corpus(tmp_path: Path) -> None:
    image = make_image(sha256="0" * 64)
    with pytest.raises(CorpusError, match="SHA-256 mismatch"):
        record(image.name, image.url, image.size, tmp_path, [image], OpenerStub(PAYLOAD))
