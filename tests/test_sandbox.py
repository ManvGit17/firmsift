"""The sandbox: its argv carries every isolation flag, and a real container has no network.

The Docker tests run the production argv builder (``docker_run_argv``) with a probe command
in place of unblob, so they test the same isolation the firmware runs under.
"""

from __future__ import annotations

import json
import subprocess
import uuid
from dataclasses import replace
from pathlib import Path

import pytest

from firmsift.config import Settings
from firmsift.unpack.sandbox import Mount, SandboxSpec, docker_run_argv, run_sandboxed
from firmsift.unpack.unblob import unpack_spec, walk_spec

PROBE = r"""
import json, os, socket
r = {"ifaces": sorted(os.listdir("/sys/class/net"))}
try:
    socket.create_connection(("1.1.1.1", 53), timeout=3).close()
    r["tcp"] = "connected"
except OSError as e:
    r["tcp"] = f"{type(e).__name__}: {e}"
try:
    socket.getaddrinfo("downloads.openwrt.org", 443)
    r["dns"] = "resolved"
except OSError as e:
    r["dns"] = f"{type(e).__name__}: {e}"
status = {}
with open("/proc/self/status") as fh:
    for line in fh:
        key, _, value = line.partition(":")
        status[key] = value.strip()
r["uid"] = os.getuid()
r["cap_eff"] = status["CapEff"]
r["no_new_privs"] = status["NoNewPrivs"]
try:
    open("/probe-write", "w").close()
    r["root_writable"] = True
except OSError:
    r["root_writable"] = False
try:
    open("/data/input/image", "ab").close()
    r["input_writable"] = True
except OSError:
    r["input_writable"] = False
print(json.dumps(r))
"""


def probe_spec(image: str, mounts: list[Mount] | None = None) -> SandboxSpec:
    return SandboxSpec(
        image=image,
        name=f"firmsift-test-{uuid.uuid4().hex[:12]}",
        entrypoint="python3",
        command=["-I", "-c", PROBE],
        mounts=mounts or [],
        memory="256m",
        cpus="1",
    )


def flag_value(argv: list[str], flag: str) -> list[str]:
    return [argv[i + 1] for i, a in enumerate(argv) if a == flag]


def test_argv_has_every_isolation_flag() -> None:
    settings = Settings()
    job = uuid.uuid4()
    for spec in (unpack_spec(job, Path("/data/store/abc"), settings), walk_spec(job, settings)):
        argv = docker_run_argv(spec)
        assert flag_value(argv, "--network") == ["none"]
        assert flag_value(argv, "--cap-drop") == ["ALL"]
        assert flag_value(argv, "--security-opt") == ["no-new-privileges"]
        assert "--read-only" in argv
        assert flag_value(argv, "--user") == ["1000:1000"]
        assert flag_value(argv, "--memory") == flag_value(argv, "--memory-swap")  # no swap
        assert flag_value(argv, "--pids-limit")
        assert flag_value(argv, "--cpus")
        assert any(v.startswith("fsize=") for v in flag_value(argv, "--ulimit"))
        assert "noexec" in flag_value(argv, "--tmpfs")[0]
        assert "@sha256:" in spec.image  # pinned by digest
        mounts = flag_value(argv, "--mount")
        assert all(m.endswith(",readonly") for m in mounts if m.startswith("type=bind"))
        assert "--privileged" not in argv
        assert not any("docker.sock" in a for a in argv)


def test_walk_mounts_the_volume_read_only() -> None:
    argv = docker_run_argv(walk_spec(uuid.uuid4(), Settings()))
    assert all(m.endswith(",readonly") for m in flag_value(argv, "--mount"))


@pytest.mark.parametrize("bad", ["/a,b", "/a=b", "", "/a\nb"])
def test_mount_rejects_unsafe_paths(bad: str) -> None:
    with pytest.raises(ValueError, match="unsafe"):
        Mount("bind", bad, "/x").spec()


@pytest.mark.docker
def test_sandbox_has_no_network(unblob_image: str, tmp_path: Path) -> None:
    image_file = tmp_path / "image"
    image_file.write_bytes(b"not firmware")
    image_file.chmod(0o444)
    spec = probe_spec(unblob_image, [Mount("bind", str(image_file), "/data/input/image")])
    result = run_sandboxed(spec, timeout_s=60)
    assert result.ok, result.stderr_tail
    probe = json.loads(result.stdout)
    assert probe["ifaces"] == ["lo"]
    assert probe["tcp"] != "connected"
    assert probe["dns"] != "resolved"
    assert probe["uid"] == 1000
    assert probe["cap_eff"] == "0000000000000000"
    assert probe["no_new_privs"] == "1"
    assert probe["root_writable"] is False
    assert probe["input_writable"] is False


@pytest.mark.docker
def test_probe_detects_a_network_when_one_exists(unblob_image: str) -> None:
    """Control: without --network none the same probe sees an interface besides lo.

    This shows the no-network assertion above is not vacuous. It sends no traffic.
    """
    list_ifaces = "import os,json;print(json.dumps(sorted(os.listdir('/sys/class/net'))))"
    spec = replace(probe_spec(unblob_image), command=["-I", "-c", list_ifaces])
    argv = docker_run_argv(spec)
    argv[argv.index("--network") + 1] = "bridge"
    name = spec.name
    try:
        out = subprocess.run(argv, capture_output=True, check=True, timeout=60).stdout
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False)
    assert set(json.loads(out)) - {"lo"}


@pytest.mark.docker
def test_timeout_kills_the_container(unblob_image: str) -> None:
    spec = replace(probe_spec(unblob_image), command=["-I", "-c", "import time; time.sleep(60)"])
    result = run_sandboxed(spec, timeout_s=3)
    assert result.timed_out
    assert not result.ok
    gone = subprocess.run(
        ["docker", "inspect", spec.name],
        capture_output=True,
        check=False,
    )
    assert gone.returncode != 0
