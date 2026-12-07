-- DNS-01 settings of an ACME issuer (docs/CERTIFICATES.md, 2.8 d):
-- {"provider": "rfc2136", "server", "zone", "tsig_name", "tsig_algorithm", "tsig_secret"} or
-- {"provider": "acme_dns", "api", "credentials_secret"}; the credentials are tenant secrets, by name.
ALTER TABLE acme_issuers ADD COLUMN dns jsonb;
