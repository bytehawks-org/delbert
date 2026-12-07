-- Central issuance (docs/CERTIFICATES.md part 4, mode B): the Core orders a certificate from an
-- ACME issuer of the tenant, with DNS-01 only, and keeps it as a version of a `tls` secret; a
-- job renews it inside the renewal window. Agents get it like any secret (`copy.content_secret`).

-- The ACME settings of a secret. The secret itself is made by the first issuance, so this row
-- may exist before it; deleting the secret deletes the row (secrets.rs).
CREATE TABLE secret_acme (
    tenant_id         uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name              text NOT NULL,
    issuer            text NOT NULL,
    domains           text[] NOT NULL,
    key_type          text NOT NULL DEFAULT 'ecdsa-p256' CHECK (key_type IN ('ecdsa-p256', 'ecdsa-p384')),
    renew_before_days integer NOT NULL DEFAULT 30 CHECK (renew_before_days BETWEEN 1 AND 180),
    -- An order is wanted whatever the expiry (new settings, or asked for).
    pending           boolean NOT NULL DEFAULT true,
    -- Not before this time: the backoff after a failure, or the lease of a running order.
    next_attempt      timestamptz NOT NULL DEFAULT now(),
    failures          integer NOT NULL DEFAULT 0,
    last_error        text,
    last_issued_at    timestamptz,
    updated_by        text NOT NULL,
    updated_at        timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, name)
);

-- The Core's ACME accounts, one per tenant, issuer and directory; credentials sealed with the
-- secrets key (covered by reseal).
CREATE TABLE acme_accounts (
    tenant_id   uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    issuer      text NOT NULL,
    directory   text NOT NULL,
    credentials bytea NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, issuer, directory)
);
