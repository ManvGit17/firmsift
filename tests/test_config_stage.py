"""The config-checks stage (firmsift/config_checks/stage.py): the sandbox spec is locked down,
and the summary is built from the scanner output without touching Docker (scan is stubbed)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest

from firmsift.config import Settings
from firmsift.config_checks import stage
from firmsift.schemas import HygieneOutput, Job, JobSource, JobStatus
from firmsift.unpack.sandbox import docker_run_argv


def _job() -> Job:
    return Job(
        id=uuid.uuid4(),
        status=JobStatus.SUCCEEDED,
        source=JobSource.UPLOAD,
        original_name="x",
        url=None,
        sha256="0" * 64,
        size=1,
        error_code=None,
        error=None,
        summary={},
        created_at=datetime(2026, 1, 1, tzinfo=UTC),
        started_at=None,
        finished_at=None,
    )


def test_checks_spec_is_read_only_and_mounts_wordlists(tmp_path: Path) -> None:
    wl = tmp_path / "mirai-botnet.txt"
    wl.write_text("root toor\n")
    spec = stage.checks_spec(uuid.uuid4(), Settings(), [wl])
    assert spec.command[0] == "-I"  # isolated interpreter
    assert spec.command.count("--wordlist") == 1
    assert spec.memory == "512m" and spec.pids_limit == 32
    # The volume and the scanner files are mounted read-only; nothing is writable.
    assert all(m.readonly for m in spec.mounts)
    argv = docker_run_argv(spec)
    assert "--network" in argv and argv[argv.index("--network") + 1] == "none"
    assert not any("docker.sock" in a for a in argv)


def test_run_checks_builds_the_summary(monkeypatch: pytest.MonkeyPatch) -> None:
    output = HygieneOutput.model_validate(
        {
            "version": 1,
            "wordlists": ["mirai-botnet.txt"],
            "roots": [
                {
                    "path": ".",
                    "credential_backups": [],
                    "configs": [],
                    "inittab": [],
                    "package_signing": {},
                    "keys": [],
                    "databases": [],
                    "accounts": [
                        {
                            "user": "root",
                            "uid": 0,
                            "shell": "/bin/ash",
                            "hash_state": "md5crypt",
                            "path": "etc/shadow",
                            "line": 1,
                            "weak": {"list": "mirai-botnet.txt", "line": 3},
                        }
                    ],
                    "services": [
                        {
                            "name": "x",
                            "path": "etc/init.d/x",
                            "prog": "/sbin/x",
                            "enabled_as": "S10x",
                            "bind_shell": False,
                        }
                    ],
                }
            ],
        }
    )
    monkeypatch.setattr(stage, "scan", lambda job_id, settings: (output, ["mirai-botnet.txt"], 0.5))
    checking = stage.run_checks(_job(), [], [], Settings())
    assert checking.summary["findings"] == len(checking.findings)
    assert checking.summary["by_severity"]["high"] == 1
    assert checking.summary["rules_version"] == "1"
    assert checking.summary["services_enabled"] == 1
    assert any(f.rule_id == "cred.hardcoded_hash" for f in checking.findings)
