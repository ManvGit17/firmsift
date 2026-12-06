"""The reviewed map from distribution packages to upstream projects and CPEs.

The data is ``catalog.toml`` next to this file. Every CPE vendor:product in it was checked
against the NVD CPE dictionary (date in ``[meta]``). Packages that match no entry are not
dropped: they become components without a CPE and are counted as ``unmapped``.
"""

from __future__ import annotations

import posixpath
import re
import tomllib
from fnmatch import fnmatchcase
from functools import cache
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

CATALOG_PATH = Path(__file__).with_name("catalog.toml")
_CPE_BASE = re.compile(r"[aoh]:[a-z0-9._\-~]+:[a-z0-9._\-~]+")

ComponentType = Literal["application", "library", "operating-system", "device-driver"]


class Entry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    type: ComponentType = "application"
    cpe: str | None = None  # "part:vendor:product"
    cpe_aliases: tuple[str, ...] = ()  # other vendor:product spellings NVD also uses
    sources: tuple[str, ...] = ()  # source package names (last part of OpenWrt's Source:)
    source_globs: tuple[str, ...] = ()  # globs over the full Source: path
    packages: tuple[str, ...] = ()  # binary package name globs; empty = every package
    interpreter: str | None = None  # required ELF interpreter substring (C library)
    version_rule: Literal["package", "kernel", "kmod"] = "package"
    signatures: tuple[str, ...] = ()  # scan.py signature keys that confirm the version
    banner_only: bool = True  # may a banner alone create this component?
    note: str | None = None

    @field_validator("cpe")
    @classmethod
    def _cpe(cls, value: str | None) -> str | None:
        if value is not None and not _CPE_BASE.fullmatch(value):
            raise ValueError(f"bad CPE base {value!r}; want part:vendor:product")
        return value

    @field_validator("cpe_aliases")
    @classmethod
    def _aliases(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for alias in value:
            if not _CPE_BASE.fullmatch(alias):
                raise ValueError(f"bad CPE alias {alias!r}")
        return value

    def matches(self, name: str, source: str | None, interpreters: frozenset[str]) -> bool:
        key = source_key(name, source)
        by_source = key in self.sources or (
            source is not None and any(fnmatchcase(source, g) for g in self.source_globs)
        )
        if not by_source:
            return False
        if self.packages and not any(fnmatchcase(name, p) for p in self.packages):
            return False
        return self.interpreter is None or any(self.interpreter in i for i in interpreters)


class OsEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str  # os-release ID
    name: str
    cpe: str

    @field_validator("cpe")
    @classmethod
    def _cpe(cls, value: str) -> str:
        if not _CPE_BASE.fullmatch(value):
            raise ValueError(f"bad CPE base {value!r}")
        return value


class Meta(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    nvd_checked: str
    note: str = ""


class Catalog(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    meta: Meta
    os: tuple[OsEntry, ...] = Field(default=())
    component: tuple[Entry, ...] = Field(default=())

    def entries_for(
        self, name: str, source: str | None, interpreters: frozenset[str]
    ) -> list[Entry]:
        return [e for e in self.component if e.matches(name, source, interpreters)]

    def by_signature(self, signature: str) -> list[Entry]:
        return [e for e in self.component if signature in e.signatures]

    def os_entry(self, os_id: str | None) -> OsEntry | None:
        return next((o for o in self.os if o.id == os_id), None)


def source_key(name: str, source: str | None) -> str:
    """OpenWrt's ``Source: package/network/services/dnsmasq`` -> ``dnsmasq``."""
    if not source:
        return name
    return posixpath.basename(source.rstrip("/")) or name


def load(path: Path = CATALOG_PATH) -> Catalog:
    with path.open("rb") as fh:
        data = tomllib.load(fh)
    catalog = Catalog.model_validate(data)
    names = [e.name for e in catalog.component]
    if len(names) != len(set(names)):
        raise ValueError("catalog component names must be unique")
    return catalog


@cache
def default_catalog() -> Catalog:
    return load()
