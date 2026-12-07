-- Phase 7: configuration and hygiene findings over the extracted filesystem (ADR 0010).
-- One row per (rule, subject); the evidence cites the file and line/offset.

ALTER TABLE jobs DROP CONSTRAINT jobs_status_check;
ALTER TABLE jobs ADD CONSTRAINT jobs_status_check
    CHECK (status IN ('queued', 'fetching', 'unpacking', 'walking', 'identifying', 'matching',
                      'analyzing', 'filtering', 'checking', 'succeeded', 'failed'));

CREATE TABLE config_findings (
    job_id         uuid NOT NULL REFERENCES jobs (id) ON DELETE CASCADE,
    rule_id        text NOT NULL,
    subject        text NOT NULL,
    severity       text NOT NULL CHECK (severity IN ('high', 'medium', 'low', 'info')),
    confidence     text NOT NULL CHECK (confidence IN ('high', 'medium')),
    title          text NOT NULL,
    detail         text NOT NULL,
    evidence       jsonb NOT NULL,
    rules_version  text NOT NULL,
    PRIMARY KEY (job_id, rule_id, subject)
);

CREATE INDEX config_findings_severity ON config_findings (job_id, severity);
