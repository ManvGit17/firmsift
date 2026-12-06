-- Phase 3: CVEs matched to each job's components against one NVD snapshot (ADR 0006).

ALTER TABLE jobs DROP CONSTRAINT jobs_status_check;
ALTER TABLE jobs ADD CONSTRAINT jobs_status_check
    CHECK (status IN ('queued', 'fetching', 'unpacking', 'walking', 'identifying', 'matching',
                      'succeeded', 'failed'));

CREATE TABLE cve_matches (
    job_id           uuid NOT NULL,
    bom_ref          text NOT NULL,
    component        text NOT NULL,
    version          text,
    cve_id           text NOT NULL,
    match_kind       text NOT NULL CHECK (match_kind IN ('exact', 'in_range', 'all_versions',
                                                         'undetermined', 'version_unknown')),
    criteria         text NOT NULL,
    version_range    text NOT NULL,
    platform_assumed boolean NOT NULL,
    cvss_score       double precision,
    severity         text,
    cvss_version     text,
    published        text,
    snapshot_id      text NOT NULL,
    PRIMARY KEY (job_id, bom_ref, cve_id),
    FOREIGN KEY (job_id, bom_ref) REFERENCES components (job_id, bom_ref) ON DELETE CASCADE
);

CREATE INDEX cve_matches_cve ON cve_matches (cve_id);
