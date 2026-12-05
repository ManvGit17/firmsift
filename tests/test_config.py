from __future__ import annotations

import pytest

from firmsift.config import UNBLOB_IMAGE, Settings


def test_password_not_in_repr(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("FIRMSIFT_DATABASE_URL", raising=False)
    monkeypatch.setenv("POSTGRES_PASSWORD", "s3cret-value")
    settings = Settings()
    assert "s3cret-value" in settings.database_url
    assert "s3cret-value" not in repr(settings)


def test_empty_env_values_mean_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FIRMSIFT_DATA", "")
    monkeypatch.setenv("FIRMSIFT_UNBLOB_IMAGE", "")
    monkeypatch.setenv("FIRMSIFT_URL_HOSTS", "")
    settings = Settings()
    assert settings.data_dir.is_absolute()
    assert settings.unblob_image == UNBLOB_IMAGE
    assert settings.url_hosts == frozenset({"downloads.openwrt.org"})
