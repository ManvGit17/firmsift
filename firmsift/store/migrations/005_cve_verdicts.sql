-- The reachability filter: the reachability filter's verdict per (component, CVE) pair (ADR 0008).
-- Verdicts never delete a match: a downgraded pair stays in cve_matches with its evidence.

ALTER TABLE jobs DROP CONSTRAINT jobs_status_check;
ALTER TABLE jobs ADD CONSTRAINT jobs_status_check
    CHECK (status IN ('queued', 'fetching', 'unpacking', 'walking', 'identifying', 'matching',
                      'analyzing', 'filtering', 'succeeded', 'failed'));

CREATE TABLE cve_verdicts (
    job_id         uuid NOT NULL REFERENCES jobs (id) ON DELETE CASCADE,
    bom_ref        text NOT NULL,
    cve_id         text NOT NULL,
    component      text NOT NULL,
    verdict        text NOT NULL CHECK (verdict IN ('not_built', 'unused', 'absent',
                       'unreachable', 'present', 'reachable', 'undecided')),
    tier           smallint CHECK (tier BETWEEN 1 AND 4),
    confidence     text CHECK (confidence IN ('high', 'medium')),
    fix_source     text NOT NULL CHECK (fix_source IN ('kernel_files', 'fix_diff',
                       'description', 'none')),
    evidence       jsonb NOT NULL,
    filter_version text NOT NULL,
    PRIMARY KEY (job_id, bom_ref, cve_id)
);
