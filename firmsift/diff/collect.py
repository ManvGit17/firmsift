"""Gather one job's full kept finding set for a release diff (Phase 9, ADR 0012).

Pure assembly over already-stored pipeline data: every kept CVE (Phase 5 — uncapped, unlike
the triage scope) and every config/hygiene finding (Phase 7). No firmware is read; this only
reads back what earlier stages stored. Each ``CveMatch`` already carries its reachability
verdict, so the diff needs nothing more to compare two jobs.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING
from uuid import UUID

from firmsift.schemas import ConfigFinding, CveMatch
from firmsift.store import findings as finding_store
from firmsift.store import jobs

if TYPE_CHECKING:
    from firmsift.store.db import Conn

_LIMIT = 10_000


@dataclass(frozen=True)
class JobFindings:
    """One job's comparable findings: its kept CVEs and its hygiene findings."""

    cves: list[CveMatch]
    hygiene: list[ConfigFinding]


def collect(conn: Conn, job_id: UUID) -> JobFindings:
    _, cves = jobs.list_cves(conn, job_id, kept=True, limit=_LIMIT)
    _, hygiene = finding_store.for_job(conn, job_id, limit=_LIMIT)
    return JobFindings(cves=cves, hygiene=hygiene)
