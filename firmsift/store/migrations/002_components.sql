-- Identification: identified components and the CycloneDX SBOM of each job.

ALTER TABLE jobs DROP CONSTRAINT jobs_status_check;
ALTER TABLE jobs ADD CONSTRAINT jobs_status_check
    CHECK (status IN ('queued', 'fetching', 'unpacking', 'walking', 'identifying',
                      'succeeded', 'failed'));

CREATE TABLE components (
    job_id       uuid NOT NULL REFERENCES jobs (id) ON DELETE CASCADE,
    bom_ref      text NOT NULL,          -- the component's bom-ref in the SBOM
    name         text NOT NULL,
    version      text,                   -- upstream version; NULL when not known
    version_kind text NOT NULL,
    type         text NOT NULL,
    cpe          text,                   -- CPE 2.3; NULL when unmapped
    cpe_source   text NOT NULL CHECK (cpe_source IN ('control', 'catalog', 'none')),
    purl         text,
    confidence   double precision NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    methods      jsonb NOT NULL,         -- the evidence behind the version claim
    packages     text[] NOT NULL DEFAULT '{}',
    files        text[] NOT NULL DEFAULT '{}',  -- paths inside the root filesystem
    properties   jsonb NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (job_id, bom_ref)
);

CREATE TABLE sboms (
    job_id       uuid PRIMARY KEY REFERENCES jobs (id) ON DELETE CASCADE,
    spec_version text NOT NULL,
    document     jsonb NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now()
);
