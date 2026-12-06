"""Host side of ``strscan.py``: run it in the sandbox and validate what it prints."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from firmsift.config import Settings
from firmsift.unpack.sandbox import Mount, SandboxSpec, run_sandboxed

STRSCAN_SRC = Path(__file__).with_name("strscan.py")
STRSCAN_DST = "/opt/firmsift/strscan.py"
TIMEOUT_S = 300


class NameTables(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    path: str
    error: str | None = None
    symbol_names: list[str] = Field(default_factory=list, max_length=100_000)
    applets: list[str] | None = Field(default=None, max_length=1000)


class _Output(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: int
    files: list[NameTables]


class NamesError(Exception):
    pass


def strscan_spec(
    name: str,
    mount: Mount,
    root: str,
    paths: Sequence[str],
    settings: Settings,
    labels: Mapping[str, str],
) -> SandboxSpec:
    return SandboxSpec(
        image=settings.unblob_image,
        name=name,
        entrypoint="python3",
        command=["-I", STRSCAN_DST, root, *paths],
        mounts=[mount, Mount("bind", str(STRSCAN_SRC), STRSCAN_DST, readonly=True)],
        labels=labels,
        memory="1g",
        cpus="1",
        pids_limit=32,
    )


def scan_names(
    name: str,
    mount: Mount,
    root: str,
    paths: Sequence[str],
    settings: Settings,
    labels: Mapping[str, str],
) -> dict[str, NameTables]:
    if not paths:
        return {}
    result = run_sandboxed(strscan_spec(name, mount, root, paths, settings, labels), TIMEOUT_S)
    if not result.ok:
        raise NamesError(f"name reader failed: exit {result.exit_code} {result.stderr_tail[-300:]}")
    try:
        out = _Output.model_validate(json.loads(result.stdout))
    except (ValueError, ValidationError) as exc:
        raise NamesError(f"name reader output did not validate: {exc}") from exc
    return {f.path: f for f in out.files}
