-- Phase 4: per-file binary analyses, cached by content hash and analyser version (ADR 0007).
-- Not tied to a job: the same libc.so in two images is analysed once. A job finds its
-- analyses through job_files.sha256.

ALTER TABLE jobs DROP CONSTRAINT jobs_status_check;
ALTER TABLE jobs ADD CONSTRAINT jobs_status_check
    CHECK (status IN ('queued', 'fetching', 'unpacking', 'walking', 'identifying', 'matching',
                      'analyzing', 'succeeded', 'failed'));

CREATE TABLE binary_analyses (
    sha256   text NOT NULL,
    analyzer text NOT NULL,
    status   text NOT NULL CHECK (status IN ('ok', 'timeout', 'failed', 'not_elf')),
    result   jsonb NOT NULL,
    seconds  double precision,
    created  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (sha256, analyzer)
);

CREATE INDEX job_files_sha256 ON job_files (sha256);
