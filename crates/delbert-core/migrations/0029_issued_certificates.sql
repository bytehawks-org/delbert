-- Certificates the Core issued to agents and proxies, for the certificate revocation list
-- (GET /v1/pki/crl). Revocation is recorded in the same transaction as its cause: an agent or a
-- proxy deleted, or the previous key retired once a renewal is confirmed.
CREATE TABLE issued_certificates (
    -- Serial number as encoded in the certificate.
    serial      bytea PRIMARY KEY,
    -- SHA-256 (hex) of the CA certificate that signed it: a CRL lists only its own CA's serials.
    issuer      text NOT NULL,
    -- `agent:<tenant>/<agent>` or `proxy:<site>`.
    subject     text NOT NULL,
    public_key  bytea NOT NULL,
    not_after   timestamptz NOT NULL,
    issued_at   timestamptz NOT NULL DEFAULT now(),
    revoked_at  timestamptz,
    -- `deleted` (the identity is gone) or `superseded` (a renewal replaced the key).
    reason      text CHECK (reason IN ('deleted', 'superseded'))
);
CREATE INDEX issued_certificates_subject_idx ON issued_certificates (subject) WHERE revoked_at IS NULL;
CREATE INDEX issued_certificates_revoked_idx ON issued_certificates (issuer, not_after) WHERE revoked_at IS NOT NULL;
