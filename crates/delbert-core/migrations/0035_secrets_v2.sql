-- Secrets v2 (docs/CERTIFICATES.md part 1): versions, kinds, metadata, delivery records.
-- Values stay write-only and sealed with the Core's age key; only metadata is readable.

-- Immutable versions; `secrets.current_version` names the one delivered (rollback moves it).
CREATE TABLE secret_versions (
    tenant_id  uuid NOT NULL,
    name       text NOT NULL,
    version    bigint NOT NULL,
    ciphertext bytea NOT NULL,
    -- Public facts derived from the value at upload (a `tls` leaf: subject, names, issuer,
    -- not_after, sha256); never the value.
    meta       jsonb NOT NULL DEFAULT '{}',
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, name, version),
    FOREIGN KEY (tenant_id, name) REFERENCES secrets (tenant_id, name) ON DELETE CASCADE
);
INSERT INTO secret_versions (tenant_id, name, version, ciphertext, created_by, created_at)
    SELECT tenant_id, name, 1, ciphertext, updated_by, updated_at FROM secrets;

ALTER TABLE secrets
    DROP COLUMN ciphertext,
    ADD COLUMN current_version bigint NOT NULL DEFAULT 1,
    ADD COLUMN kind text NOT NULL DEFAULT 'opaque' CHECK (kind IN ('opaque', 'password', 'tls', 'ssh_key')),
    ADD COLUMN description text NOT NULL DEFAULT '',
    ADD COLUMN labels jsonb NOT NULL DEFAULT '{}',
    -- Declared, or derived from the current version for `tls`.
    ADD COLUMN expires_at timestamptz,
    -- A reminder: `secret.rotation_due` once the current version is older.
    ADD COLUMN rotate_every_days integer CHECK (rotate_every_days BETWEEN 1 AND 3650),
    -- Smallest expiry threshold already raised (0 = expired), and the version whose rotation
    -- reminder was raised; both reset by a new current version.
    ADD COLUMN alerted_days integer,
    ADD COLUMN rotation_alerted_version bigint;
ALTER TABLE secrets ALTER COLUMN current_version DROP DEFAULT;

-- Which agent received which version: one row the first time an effective policy carried it.
CREATE TABLE secret_issues (
    tenant_id uuid NOT NULL,
    agent_id  uuid NOT NULL REFERENCES agents (id) ON DELETE CASCADE,
    name      text NOT NULL,
    version   bigint NOT NULL,
    issued_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, name, version),
    FOREIGN KEY (tenant_id, name) REFERENCES secrets (tenant_id, name) ON DELETE CASCADE
);

UPDATE roles SET permissions = array_append(permissions, 'secrets:rollback')
 WHERE name = 'tenant-admin' AND NOT ('secrets:rollback' = ANY (permissions));
