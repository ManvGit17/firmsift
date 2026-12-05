import importlib

import pytest

import firmsift
from firmsift.__main__ import main

SUBPACKAGES = [
    "intake",
    "unpack",
    "identify",
    "cve",
    "binary",
    "reachability",
    "config_checks",
    "score",
    "triage",
    "schemas",
    "corpus",
    "config",
    "streams",
    "store",
]


@pytest.mark.parametrize("name", SUBPACKAGES)
def test_subpackage_imports(name: str) -> None:
    module = importlib.import_module(f"firmsift.{name}")
    assert module.__doc__


def test_version() -> None:
    assert firmsift.__version__ == "0.0.1"


def test_cli_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert "firmsift 0.0.1" in capsys.readouterr().out
