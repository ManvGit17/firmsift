-- Phase 1: firmware jobs and the inventory of their extracted files.

CREATE TABLE jobs (
    id            uuid PRIMARY KEY,
    status        text NOT NULL
                  CHECK (status IN ('queued', 'fetching', 'unpacking', 'walking',
                                    'succeeded', 'failed')),
    source        text NOT NULL CHECK (source IN ('upload', 'url')),
    original_name text,
    url           text,
    sha256        text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    size          bigint,
    volume        text,
    error_code    text,
    error         text,
    summary       jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at    timestamptz NOT NULL DEFAULT now(),
    started_at    timestamptz,
    finished_at   timestamptz,
    CHECK ((source = 'url') = (url IS NOT NULL)),
    CHECK ((status = 'failed') = (error_code IS NOT NULL))
);

-- The worker claims the oldest queued job with FOR UPDATE SKIP LOCKED.
CREATE INDEX jobs_queued_idx ON jobs (created_at) WHERE status = 'queued';

CREATE TABLE job_files (
    job_id      uuid NOT NULL REFERENCES jobs (id) ON DELETE CASCADE,
    path        text NOT NULL,          -- relative to the unblob extract directory
    rootfs      text,                   -- the root filesystem it belongs to, if any
    rootfs_path text,                   -- path inside that root filesystem
    kind        text NOT NULL
                CHECK (kind IN ('binary', 'library', 'kernel_module', 'script', 'config',
                                'cert_key', 'symlink', 'other')),
    size        bigint NOT NULL,
    mode        integer NOT NULL,
    sha256      text,
    link_target text,
    flags       text[] NOT NULL DEFAULT '{}',
    detail      jsonb,
    PRIMARY KEY (job_id, path)
);

CREATE INDEX job_files_kind_idx ON job_files (job_id, kind);
