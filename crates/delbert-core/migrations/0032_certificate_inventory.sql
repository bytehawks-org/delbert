-- Inventory of the certificates the agents report (docs/CERTIFICATES.md "Inventory and alerts").
-- Today one source: the `tls_watch` verb. A row is the certificate found at one path of one
-- agent; every report that carries the inventory replaces that agent's rows. Reported by the
-- agent about itself: informational, never used for a decision.
CREATE TABLE certificates (
    id          bigserial PRIMARY KEY,
    tenant_id   uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    agent_id    uuid NOT NULL REFERENCES agents (id) ON DELETE CASCADE,
    source      text NOT NULL CHECK (source IN ('tls_watch')),
    -- Id of the policy resource that watches it, and the path on the host.
    resource    text NOT NULL,
    path        text NOT NULL,
    -- Public fields of the certificate; NULL with `error` when the file is missing or unreadable.
    sha256      text,
    serial      text,
    subject     text,
    issuer      text,
    sans        text[] NOT NULL DEFAULT '{}',
    not_before  timestamptz,
    not_after   timestamptz,
    error       text,
    first_seen  timestamptz NOT NULL DEFAULT now(),
    last_seen   timestamptz NOT NULL DEFAULT now(),
    -- When `sha256` last changed (a renewal), NULL until it does.
    renewed_at  timestamptz,
    -- Smallest alert threshold (days left; 0 = expired) already raised for this certificate.
    -- Reset when the certificate changes.
    alerted_days integer,
    UNIQUE (agent_id, source, path)
);
CREATE INDEX certificates_tenant_idx ON certificates (tenant_id, id);
CREATE INDEX certificates_expiry_idx ON certificates (not_after) WHERE sha256 IS NOT NULL;
