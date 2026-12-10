"""The exported n8n workflows (n8n/*.json) parse, use core nodes, read hosts from the
environment, and carry no credentials — the "no credentials in exports" rule, CI-guarded."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

import pytest

N8N_DIR = Path(__file__).resolve().parents[1] / "n8n"
WORKFLOWS = sorted(N8N_DIR.glob("*.json"))


def _load(path: Path) -> dict[str, Any]:
    return cast("dict[str, Any]", json.loads(path.read_text(encoding="utf-8")))


def test_three_workflows_present() -> None:
    names = {p.name for p in WORKFLOWS}
    assert names == {"01-intake.json", "02-review.json", "03-release-watch.json"}


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_workflow_is_well_formed(path: Path) -> None:
    wf = _load(path)
    assert isinstance(wf.get("nodes"), list) and wf["nodes"], "workflow has nodes"
    assert "connections" in wf
    node_names = {n["name"] for n in wf["nodes"]}
    for node in wf["nodes"]:
        assert node["type"].startswith("n8n-nodes-base."), node["type"]
        # No credential references: exports must import without any stored secret.
        assert "credentials" not in node, f"{node['name']} carries credentials"
        # Connections only point at real nodes.
    for source, outputs in wf["connections"].items():
        assert source in node_names, source
        for branch in outputs.get("main", []):
            for edge in branch:
                assert edge["node"] in node_names, edge["node"]


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_hosts_come_from_env(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    assert "$env.FIRMSIFT_API_BASE" in text, "the API base must be an env expression"
    # No API base baked in as a literal host.
    assert "http://host.docker.internal:8000" not in text
    assert "127.0.0.1:8000" not in text


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_no_secret_shaped_values(path: Path) -> None:
    text = path.read_text(encoding="utf-8").lower()
    for marker in ("authorization", "bearer ", "api_key", "apikey", "password", "secret", "token"):
        assert marker not in text, f"{path.name} contains a secret-shaped value: {marker}"


def test_workflows_have_a_trigger() -> None:
    triggers = {"n8n-nodes-base.scheduleTrigger", "n8n-nodes-base.webhook"}
    for path in WORKFLOWS:
        types = {n["type"] for n in _load(path)["nodes"]}
        assert types & triggers, f"{path.name} has no trigger node"


def test_review_has_callback_and_record() -> None:
    wf = _load(N8N_DIR / "02-review.json")
    text = json.dumps(wf)
    assert "firmsift-review" in text  # the approve/dismiss callback path
    assert "/reviews" in text  # posts the decision back to the API


def test_release_watch_calls_diff() -> None:
    assert "/diff" in json.dumps(_load(N8N_DIR / "03-release-watch.json"))
