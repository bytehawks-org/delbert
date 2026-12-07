-- Retiring (deleting) an artifact (docs/API.md "Artifacts"). Versions stay immutable for audit:
-- a retirement is a tombstone that hides every version up to `version`. A later upload of the
-- same name starts a new, visible version. Global artifacts use the nil tenant id.
CREATE TABLE artifact_retirements (
    tenant_id  uuid NOT NULL,
    name       text NOT NULL,
    version    bigint NOT NULL,
    retired_by text NOT NULL,
    retired_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, name, version)
);
