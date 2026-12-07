-- ACME issuers of a tenant (docs/CERTIFICATES.md part 2). An issuer is a delegation boundary:
-- `certificate` resources name it, and may only ask for names inside `allowed_domains`. The Core
-- delivers it, inside the signed effective policy, only to agents whose policy uses it; the EAB
-- key stays a tenant secret (by name), sealed to the agent like any other secret.
CREATE TABLE acme_issuers (
    id              bigserial PRIMARY KEY,
    tenant_id       uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name            text NOT NULL,
    directory       text NOT NULL CHECK (directory LIKE 'https://%'),
    contact         text[] NOT NULL DEFAULT '{}',
    allowed_domains text[] NOT NULL,
    eab_kid         text,
    eab_secret      text,
    -- CA certificates that alone are trusted for the directory's HTTPS (a private ACME CA).
    ca_pem          text,
    updated_by      text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name),
    CHECK ((eab_kid IS NULL) = (eab_secret IS NULL))
);

-- The inventory also keeps what `certificate` resources hold.
ALTER TABLE certificates DROP CONSTRAINT certificates_source_check;
ALTER TABLE certificates ADD CONSTRAINT certificates_source_check CHECK (source IN ('tls_watch', 'certificate'));
