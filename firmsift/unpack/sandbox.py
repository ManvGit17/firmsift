"""The locked-down ``docker run`` used for everything that touches firmware content.

Every container that reads an image or an extracted tree is built by :func:`docker_run_argv`,
so the isolation flags live in one place and the no-network test exercises the real argv:

- ``--network none``: no interfaces except loopback.
- ``--cap-drop ALL`` + ``no-new-privileges``: no capabilities, no setuid escalation.
- ``--read-only`` root filesystem and a small ``noexec`` tmpfs for ``/tmp``.
- non-root user, and memory (no extra swap), CPU, PID, per-file size and open-file limits.
- inputs are mounted read-only; outputs go only to a Docker named volume.

The worker also enforces a wall-clock timeout and kills the container when it is exceeded.
"""

from __future__ import annotations

import json
import subprocess
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Literal

from firmsift.config import GIB

DOCKER = "docker"
STDERR_TAIL = 4000


@dataclass(frozen=True)
class Mount:
    kind: Literal["bind", "volume"]
    source: str
    target: str
    readonly: bool = True

    def spec(self) -> str:
        for part in (self.source, self.target):
            if not part or any(c in part for c in ",=\n\"'"):
                raise ValueError(f"unsafe mount path {part!r}")
        opts = f"type={self.kind},src={self.source},dst={self.target}"
        return opts + (",readonly" if self.readonly else "")


@dataclass(frozen=True)
class SandboxSpec:
    image: str
    name: str
    command: Sequence[str]
    entrypoint: str | None = None
    mounts: Sequence[Mount] = ()
    labels: Mapping[str, str] = field(default_factory=dict)
    env: Mapping[str, str] = field(default_factory=dict)
    memory: str = "2g"
    cpus: str = "2"
    pids_limit: int = 256
    tmpfs_size: str = "256m"
    max_file_bytes: int = 2 * GIB
    max_open_files: int = 4096
    user: str = "1000:1000"


def docker_run_argv(spec: SandboxSpec, docker: str = DOCKER) -> list[str]:
    argv = [
        docker,
        "run",
        "--name",
        spec.name,
        "--network",
        "none",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--read-only",
        "--tmpfs",
        f"/tmp:rw,noexec,nosuid,nodev,size={spec.tmpfs_size}",  # noqa: S108 - container path
        "--user",
        spec.user,
        "--pids-limit",
        str(spec.pids_limit),
        "--memory",
        spec.memory,
        "--memory-swap",
        spec.memory,
        "--cpus",
        spec.cpus,
        "--ulimit",
        f"fsize={spec.max_file_bytes}",
        "--ulimit",
        f"nofile={spec.max_open_files}:{spec.max_open_files}",
        "--label",
        "firmsift.sandbox=1",
    ]
    for key, value in spec.labels.items():
        argv += ["--label", f"{key}={value}"]
    for key, value in spec.env.items():
        if not key.isidentifier() or "\n" in value:
            raise ValueError(f"unsafe environment variable {key!r}")
        argv += ["-e", f"{key}={value}"]
    for mount in spec.mounts:
        argv += ["--mount", mount.spec()]
    if spec.entrypoint is not None:
        argv += ["--entrypoint", spec.entrypoint]
    argv.append(spec.image)
    argv += list(spec.command)
    return argv


@dataclass(frozen=True)
class RunResult:
    exit_code: int | None
    oom_killed: bool
    timed_out: bool
    stdout: bytes
    stderr_tail: str
    seconds: float

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.oom_killed and not self.timed_out


def _docker(*args: str, timeout: float = 60) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(  # noqa: S603 - fixed argv, no shell
        [DOCKER, *args], capture_output=True, timeout=timeout, check=False
    )


def run_sandboxed(spec: SandboxSpec, timeout_s: float, *, capture_stdout: bool = True) -> RunResult:
    """Run ``spec`` to completion or until ``timeout_s``; always remove the container."""
    _docker("rm", "-f", spec.name)  # a leftover from a crashed worker would block the name
    argv = docker_run_argv(spec)
    started = time.monotonic()
    proc = subprocess.Popen(  # noqa: S603 - argv built above, no shell
        argv,
        stdout=subprocess.PIPE if capture_stdout else subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    timed_out = False
    try:
        out, err = proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        timed_out = True
        _docker("kill", spec.name)
        out, err = proc.communicate(timeout=60)
    seconds = round(time.monotonic() - started, 2)

    exit_code: int | None = proc.returncode
    oom = False
    inspected = _docker("inspect", "--format", "{{json .State}}", spec.name)
    if inspected.returncode == 0:
        state = json.loads(inspected.stdout)
        oom = bool(state.get("OOMKilled"))
        exit_code = int(state.get("ExitCode", exit_code if exit_code is not None else -1))
    _docker("rm", "-f", spec.name)
    return RunResult(
        exit_code=exit_code,
        oom_killed=oom,
        timed_out=timed_out,
        stdout=out or b"",
        stderr_tail=(err or b"")[-STDERR_TAIL:].decode("utf-8", "replace"),
        seconds=seconds,
    )


def volume_create(name: str, labels: Mapping[str, str]) -> None:
    args = ["volume", "create"]
    for key, value in labels.items():
        args += ["--label", f"{key}={value}"]
    result = _docker(*args, name)
    if result.returncode != 0:
        raise RuntimeError(f"docker volume create failed: {result.stderr.decode(errors='replace')}")


def volume_remove(name: str) -> bool:
    return _docker("volume", "rm", "-f", name).returncode == 0


def volume_exists(name: str) -> bool:
    return _docker("volume", "inspect", name).returncode == 0


def docker_available() -> bool:
    try:
        return _docker("info", "--format", "{{.ServerVersion}}", timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def image_present(image: str) -> bool:
    return _docker("image", "inspect", image).returncode == 0


def image_id(image: str) -> str | None:
    """The local image's ID (``sha256:…``), or None when it isn't present."""
    result = _docker("image", "inspect", "--format", "{{.Id}}", image)
    return result.stdout.decode().strip() if result.returncode == 0 else None
