-- LDAP / Active Directory login (docs/RBAC.md "Directory login"). A provider is either OpenID
-- Connect (the existing columns) or an LDAP directory: then `issuer` holds the URL, `client_id` the
-- service account DN, `client_secret` its sealed password, `groups_claim` the group name attribute,
-- and `ldap` the rest of the settings. Mappings, accounts and assignment provenance are shared.
ALTER TABLE sso_providers
    ADD COLUMN kind text NOT NULL DEFAULT 'oidc' CHECK (kind IN ('oidc', 'ldap')),
    ADD COLUMN ldap jsonb;
