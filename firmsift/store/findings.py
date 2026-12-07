"""Configuration/hygiene findings of a job (Phase 7, ADR 0010)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any
from uuid import UUID

from psycopg.types.json import Jsonb

from firmsift.schemas import ConfigFinding, FindingEvidence
from firmsift.store.db import Conn
from firmsift.store.jobs import scrub

_COLUMNS = "rule_id, subject, severity, confidence, title, detail, evidence, rules_version"


def write(conn: Conn, job_id: UUID, findings: Sequence[ConfigFinding]) -> None:
    """Replace the job's findings (call inside the caller's transaction)."""
    conn.execute("DELETE FROM config_findings WHERE job_id = %s", (job_id,))
    with conn.cursor() as cur:
        cur.executemany(
            f"INSERT INTO config_findings (job_id, {_COLUMNS})"  # noqa: S608 - constant columns
            " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
            [
                (
                    job_id,
                    f.rule_id,
                    scrub(f.subject),
                    f.severity,
                    f.confidence,
                    scrub(f.title),
                    scrub(f.detail),
                    Jsonb(scrub([e.model_dump() for e in f.evidence])),
                    f.rules_version,
                )
                for f in findings
            ],
        )


def replace(
    conn: Conn, job_id: UUID, findings: Sequence[ConfigFinding], summary: dict[str, Any]
) -> None:
    """A re-run of the checks on a finished job: swap its findings and ``summary.config``."""
    with conn.transaction():
        write(conn, job_id, findings)
        conn.execute(
            "UPDATE jobs SET summary = jsonb_set(summary, '{config}', %s) WHERE id = %s",
            (Jsonb(scrub(summary)), job_id),
        )


def _row(row: Any) -> ConfigFinding:
    return ConfigFinding(
        rule_id=row["rule_id"],
        subject=row["subject"],
        severity=row["severity"],
        confidence=row["confidence"],
        title=row["title"],
        detail=row["detail"],
        evidence=[FindingEvidence.model_validate(e) for e in row["evidence"]],
        rules_version=row["rules_version"],
    )


def for_job(
    conn: Conn,
    job_id: UUID,
    *,
    severity: str | None = None,
    rule: str | None = None,
    offset: int = 0,
    limit: int = 100,
) -> tuple[int, list[ConfigFinding]]:
    where = ["job_id = %s"]
    params: list[Any] = [job_id]
    if severity:
        where.append("severity = %s")
        params.append(severity)
    if rule:
        where.append("rule_id = %s")
        params.append(rule)
    clause = " AND ".join(where)
    count_row = conn.execute(
        f"SELECT count(*) AS n FROM config_findings WHERE {clause}",  # noqa: S608 - clause is fixed
        params,
    ).fetchone()
    total = count_row["n"] if count_row else 0
    order = "CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 WHEN 'low' THEN 2 ELSE 3 END"
    rows = conn.execute(
        f"SELECT {_COLUMNS} FROM config_findings WHERE {clause}"  # noqa: S608 - columns/clause fixed
        f" ORDER BY {order}, rule_id, subject OFFSET %s LIMIT %s",
        [*params, offset, limit],
    ).fetchall()
    return total, [_row(r) for r in rows]


def counts_by_severity(conn: Conn, job_id: UUID) -> dict[str, int]:
    rows = conn.execute(
        "SELECT severity, count(*) AS n FROM config_findings WHERE job_id = %s GROUP BY severity",
        (job_id,),
    ).fetchall()
    return {r["severity"]: r["n"] for r in rows}
