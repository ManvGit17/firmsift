-- Phase 10: human review decisions on findings that need a human (ADR 0013).
-- A separate, persisted human layer: approving or dismissing a finding here never changes the
-- reachability filter's own verdict (cve_verdicts, ADR 0008). Keyed like the diff, by
-- (kind, ref, subject): ref is the CVE id (cve) or the rule id (hygiene); subject is the
-- component (cve) or the finding subject such as file+line (hygiene). A re-click upserts.

CREATE TABLE reviews (
    job_id      uuid NOT NULL REFERENCES jobs (id) ON DELETE CASCADE,
    kind        text NOT NULL CHECK (kind IN ('cve', 'hygiene')),
    ref         text NOT NULL,
    subject     text NOT NULL DEFAULT '',
    decision    text NOT NULL CHECK (decision IN ('approve', 'dismiss')),
    note        text,
    reviewer    text,
    decided_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (job_id, kind, ref, subject)
);

CREATE INDEX reviews_decided_at ON reviews (job_id, decided_at DESC);
