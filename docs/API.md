# Delbert - Core API

JSON over HTTP, served by `delbert-core` (Axum). Interactive documentation: `/swagger-ui` and `/openapi.json` (generated with utoipa; disable with `DELBERT_API_DOCS=false`). Everything except `/healthz`, `GET /v1/ca`, `GET /v1/pki/crl`, `POST /v1/auth/login` and the documentation requires `Authorization: Bearer <session token>` and the permission listed below. Agents do not use this API: they talk to the Core over NATS ([ABSTRACT.md](ABSTRACT.md) §2).

## Policy dry run

`POST /v1/tenants/{tenant}/policies/validate` with `{"yaml": "..."}` runs the checks of a save (syntax, schema, tenant match, name, content-source ownership) and answers `{name, next_version, approval_required, warnings, impact, impact_truncated}` without storing anything or writing an audit event. `impact` lists the agents whose conflicts would change once the version is live (`added`, `removed`; at most 1000 agents are compiled). Needs `policies:write`.

## Configuration (file and environment)

`delbert-core --config <file>` (or `DELBERT_CONFIG`) reads a TOML file whose settings map one-to-one to the variables below (`[server] bind` is `DELBERT_BIND`; the example [deploy/delbert-core.example.toml](../deploy/delbert-core.example.toml) lists every key). **The environment wins over the file**, which wins over the default. Unknown keys and wrong types are errors. `delbert-core [--config <file>] --check-config` prints the effective configuration with the origin of each value (secrets masked), reports missing files, bad numbers and invalid choices, and exits non-zero on problems without starting anything. Use the `*_file` settings for secrets.

| Variable | Meaning |
|----------|---------|
| `DELBERT_TLS_CERT_FILE`, `DELBERT_TLS_KEY_FILE` | Serve the API over HTTPS (required in production: enrollment keys and artifacts travel here); without them plain HTTP with a warning |
| `DELBERT_CA_CERT_FILE`, `DELBERT_CA_KEY_FILE` | The Delbert CA (create with `delbert-pki init`); without it enrollment is disabled |
| `DELBERT_CA_BACKEND` | CA implementation behind the `CertificateAuthority` trait: `rcgen` (default, the only one built; pure Rust). A backend such as OpenSSL is one trait implementation plus a conformance test away (`crates/delbert-pki/src/ca.rs`) |
| `DELBERT_AGENT_CERT_DAYS` | Validity of agent certificates, default 365; agents renew on their own |
| `DELBERT_SECRETS_KEY_FILE` | age identity that seals tenant secrets at rest (`delbert-pki secrets-key`); without it the secret store is disabled |
| `NATS_CA_FILE`, `NATS_CLIENT_CERT_FILE`, `NATS_CLIENT_KEY_FILE` | mTLS towards NATS (client certificate from `delbert-pki issue-client core-nats`) |
| `DELBERT_NATS_ISSUER_SEED_FILE`, `NATS_AUTH_USER`, `NATS_AUTH_PASSWORD` | Enable the NATS authorization callout (seed from `delbert-pki nats-issuer`; the Core's callout service connects with this static user) |
| `DELBERT_NATS_XKEY_SEED_FILE` | Curve key of the callout (`delbert-pki nats-issuer` or `bootstrap` writes `nats-xkey.seed`/`.pub`; the public key goes into `xkey` of the NATS `auth_callout` block). Requests and responses are then encrypted, and a plain request is ignored. Without it a warning at start |
| `NATS_SYSTEM_USER`, `NATS_SYSTEM_PASSWORD` | A user of the NATS system account (listed in `auth_users`): deleting an agent or a proxy, or confirming a renewal (the previous key is retired), closes that identity's open connections at once (`$SYS.REQ.SERVER.<id>.KICK`). Without it they end at session expiry |
| `DELBERT_NATS_ACCOUNT`, `DELBERT_NATS_SESSION_SECS` | NATS account the clients are placed in (default `APP`) and how long a connection may live before it must be authorized again (default 900) |
| `DELBERT_PUBLIC_NATS_URL` | NATS URL handed to agents at enrollment |
| `DELBERT_ARTIFACT_STORE` | Where artifact content lives: `local` (default; directory `DELBERT_ARTIFACT_DIR`, default `./data/artifacts`, `/var/lib/delbert-core/artifacts` in the image) or `s3` (any S3-compatible service, e.g. Garage). PostgreSQL only keeps metadata |
| `DELBERT_S3_ENDPOINT`, `DELBERT_S3_BUCKET`, `DELBERT_S3_REGION` (default `garage`), `DELBERT_S3_ACCESS_KEY`, `DELBERT_S3_SECRET_KEY` or `DELBERT_S3_SECRET_KEY_FILE` | S3 settings (path-style addressing; `http://` endpoints are accepted for development only). The Core checks reachability and credentials at startup |
| `DELBERT_PUBLIC_URL` | Public base URL of the Core (`https://delbert.example.com`); SSO redirect URIs are `<url>/v1/auth/sso/<provider>/callback` |
| `DELBERT_UI_URL` | Where the browser is sent after SSO (with `?code=`, or `?sso_error=`); default `/` |
| `DELBERT_LOCAL_LOGIN` | `all` (default) or `admins`: with SSO in charge, only users holding a global role (break-glass administrators) may use a local password |
| `DELBERT_CONTENT_DIR` | Base directory for content sources: `directory` sources are names under it, git mirrors live in `.git-mirrors` (default `./data/content`, `/var/lib/delbert-core/content` in the image) |
| `DELBERT_CONTENT_ALLOW_TENANT_GIT` | `true` lets tenant administrators define git sources (the Core then fetches from URLs they choose); default `false` |
| `DELBERT_CONTENT_ALLOW_FILE` | `true` allows `file://` remotes (air-gapped local repositories, tests); default `false` |
| `DELBERT_CONTENT_POLL` | `false` disables the background polling of sources with `poll_secs` (default on) |
| `DELBERT_MFA_REQUIRED` | `none` (default), `admins` (users with a global role) or `all`: who must set up TOTP. Without it such a user only reaches the profile and the enrolment endpoints |
| `DELBERT_COOKIE_INSECURE` | `true` drops the `Secure` flag of the session cookie (plain-HTTP development only) |
| `DELBERT_TRUST_FORWARDED` | `true` takes the client address from `X-Forwarded-For` (only behind trusted reverse proxies); used for login throttling, enrollment throttling and the session list |
| `DELBERT_TRUST_FORWARDED_HOPS` | With the above: how many trusted reverse proxies append to `X-Forwarded-For`, default 1 (1-10). The client is the entry that many from the right; entries further left are client-supplied and ignored. A single proxy that replaces or appends: 1. CDN then ingress: 2. A shorter list, or an entry that is not an IP address, falls back to the connection's address |
| `DELBERT_APPROVAL_DEFAULT` | `true` = new tenants require policy approval (default `false`) |
| `DATABASE_URL` | PostgreSQL connection of the runtime role (member of `delbert_app`, see Database) (required) |
| `DATABASE_MIGRATE_URL` | Schema owner connection used only to run migrations; defaults to `DATABASE_URL` |
| `DELBERT_BOOTSTRAP_ADMIN_PASSWORD` | Creates user `admin` (role `admin`) when the database has no users; at least 12 characters |
| `NATS_URL`, `NATS_USER`, `NATS_PASSWORD` | Message bus; without it there are no notifications and agents cannot pull |
| `DELBERT_BIND` | Listen address, default `0.0.0.0:8080` |
| `DELBERT_SIGNING_KEY_FILE`, `DELBERT_SIGNING_KID` | Policy Signing Key (base64 seed from `delbert-sign keygen`) and its key id; without them no policy can be issued |
| `DELBERT_SIGNING_PUBLISH_KEYS`, `DELBERT_SIGNING_RETIRE_KEYS` | Signing-key rotation: `kid=publickey,...` announced to agents, `kid,...` agents forget ([ROTATION.md](ROTATION.md)) |
| `DELBERT_CA_EXTRA_FILES`, `DELBERT_CA_RETIRE`, `DELBERT_CERT_RENEW_ISSUED_BEFORE` | Internal CA rotation: other CAs to announce, fingerprints to forget, renew certificates issued before (Unix seconds) ([ROTATION.md](ROTATION.md)) |
| `DELBERT_SECRETS_OLD_KEY_FILES` | Previous secrets keys, comma separated, readable while re-sealing |
| `DELBERT_POLICY_TTL_SECS` | Validity of issued policies, default 86400 |
| `DELBERT_AUDIT_ANCHOR_SECS` | Interval of the automatic audit anchors (needs a signing key), default 3600, at least 10 |
| `DELBERT_AUDIT_SIGNING_KEY_FILE` / `DELBERT_AUDIT_SIGNING_KID` | Optional dedicated key (same format as the policy key, `delbert-sign keygen`) for the audit anchors; must differ from the policy-signing key. Without it the policy-signing key signs the anchors; anchors signed with another key keep verifying while its public key is known (`DELBERT_AUDIT_ANCHOR_KEYS` for a retired one) |
| `DELBERT_AUDIT_ANCHOR_FILE` | File each new audit anchor is appended to as an NDJSON line (put it on storage the database administrators cannot write) |
| `DELBERT_SIEM_URL` | Export the audit trail: `syslog+tls://host:port` (RFC 5424 over TLS) or `https://...` (NDJSON POST); see [install.md](install.md) "Audit export and retention" |
| `DELBERT_SIEM_TOKEN_FILE` (or `DELBERT_SIEM_TOKEN`), `DELBERT_SIEM_CA_FILE` | Bearer token of the HTTP sink; extra CA (PEM) to trust |
| `DELBERT_SIEM_BATCH`, `DELBERT_SIEM_SECS` | Events per batch (default 500, 1-10000); pause when idle (default 30 s) |
| `DELBERT_CERT_ALERT_DAYS` | Certificate expiry alert thresholds in days, comma-separated (default `30,14,7`); the widest is also the `expiring` window of the inventory ([CERTIFICATES.md](CERTIFICATES.md)) |
| `DELBERT_AUDIT_RETENTION_DAYS` | Remove events older than this (at least 30; default 0 = keep), up to an exported anchor |
| `DELBERT_AUDIT_ANCHOR_KEYS` | `kid=publickey,...`: former signing keys kept only to verify the anchors they signed (see "Audit anchors") |
| `DELBERT_CONFLICT_STRATEGY` | Comma-separated chain of `specificity`, `priority`, `error` (default `error`); `error` is always the implicit last resort. A tenant can set its own (settings `conflict_strategy`); policies and resources can override it ([POLICY.md](POLICY.md) "Conflicts") |
| `DELBERT_API_DOCS` | `false` disables Swagger UI and `/openapi.json` |

## Authentication and RBAC

- `POST /v1/auth/login` with `{username, password}` returns a session token valid 8 hours (Argon2id passwords; only the SHA-256 of the token is stored). `POST /v1/auth/logout` revokes it; changing a password or deactivating a user revokes their sessions.
- **Sessions:** 8 h absolute, 30 min idle. `POST /v1/auth/login` with `"cookie": true` also sets `delbert_session` (`HttpOnly; SameSite=Strict; Secure`) and returns a `csrf_token`; cookie-authenticated unsafe requests must carry it as `X-CSRF-Token`. Bearer use needs no CSRF token. `GET/DELETE /v1/me/sessions[/{id}]` list and revoke own sessions, `DELETE /v1/users/{u}/sessions` revokes a user's.
- **MFA (TOTP, RFC 6238):** `POST /v1/me/mfa/enroll` → secret and `otpauth://` URI (the secret is sealed with the Core key; MFA needs `DELBERT_SECRETS_KEY_FILE`), `POST /v1/me/mfa/confirm {code}` → 10 single-use recovery codes (shown once), `POST /v1/me/mfa/disable {password, code}`. With MFA on, login returns `mfa_required: true` and a 5-minute pending session that opens nothing but `POST /v1/auth/mfa {code}` (TOTP or recovery code). A TOTP step is accepted once (replay protection). `DELETE /v1/users/{u}/mfa` resets a user's factor and ends their sessions.
- **Throttling:** failed logins (and failed second factors) within 15 minutes are counted per (user, address) — 5 —, per address — 30 — and per user — 20 —; beyond that login answers 429, even with the right password. Counting per pair keeps a stranger from locking the real user out. Attempts, throttling and MFA results are audited.
- **API tokens** (`dlb_...`): `POST /v1/me/tokens {name, permissions, tenant?, expires_in_days}` (needs `tokens:manage`; 1-365 days, always expiring) returns the token once; `GET /v1/me/tokens`, `DELETE /v1/me/tokens/{id}`. A token acts as its owner reduced to the listed permissions (and to one tenant if set); the owner's rights are read at every use, so a token never exceeds them, and it stops with the owner. Tokens cannot create tokens, use `/v1/me` or manage MFA and sessions, and tenant tokens cannot carry platform-wide permissions.
- **Service accounts**: `POST /v1/users {username, service: true, assignments}` creates a user without password or login; an administrator issues its tokens with `POST /v1/users/{username}/tokens` (same body as above, limited to the service account's own permissions).
- **Change requests**: with `approval_required` (tenant) or the global setting on, writes to artifacts and variables answer `202 Accepted` with a change request that another person approves ([RBAC.md](RBAC.md)).
- **Single sign-on (OpenID Connect):** providers are managed at `/v1/sso/providers` (`sso:read`/`sso:write`, global; the client secret is sealed and never returned) with group → role mappings (`{group, role, tenant?}`; the role's scope must fit). Any compliant provider works: Keycloak (verified against 26.4 with a group-membership mapper to the `groups` claim), Microsoft Entra ID (v2.0 issuer `https://login.microsoftonline.com/<tenant id>/v2.0`; map group object IDs or app roles via `groups_claim: "roles"`; users in more than ~200 groups get a claim overage that is not followed yet). Flow: `GET /v1/auth/sso/{provider}/login` → provider → `/callback` (authorization code + PKCE S256, state and nonce single use, signature/issuer/audience/expiry checked by the `openidconnect` crate) → redirect to `DELBERT_UI_URL?code=…` → `POST /v1/auth/sso/exchange {code, cookie?}` returns a normal session (the code lives 60 s and works once). `GET /v1/auth/sso/providers` lists the enabled ones for the login page. Users are keyed by the stable `sub`; a **name that already exists locally is never adopted** (refused, no linking by name or email); `require_mapping` (default) refuses logins with no mapped group and strips the previously granted roles; roles given by a login are replaced at the next login and never touch manually assigned ones; MFA is the provider's job for SSO users. Issuers must be `https://` (plain `http://` only when `DELBERT_COOKIE_INSECURE=true`). **SAML** goes through an OIDC broker (Keycloak, verified end to end: [RBAC.md](RBAC.md) "SAML").
- **Directory login (LDAP / Active Directory):** a provider with `kind: "ldap"` and `ldap: {url, start_tls, bind_dn, bind_password, user_base, user_filter, username_attr, id_attr, group_base, group_filter, group_name_attr, ca_pem}` (the bind password is sealed and write-only; `issuer`/`client_id`/`scopes` are not used). `POST /v1/auth/ldap/{provider}/login {username, password, cookie?}` (public, throttled) answers like `/v1/auth/login`: `401` bad credentials, `403` no mapped group, `502` directory unreachable or its certificate refused, `429` throttled. `GET /v1/auth/sso/providers` gives `kind` so the login page shows a form for `ldap` and a link for `oidc`; the OIDC endpoints answer `404` for a directory. TLS is required (`ldaps://` or StartTLS); directory users follow the local MFA policy. Details and the Active Directory settings: [RBAC.md](RBAC.md) "Directory login".
- A role is a list of `resource:action` permissions (`*` = everything, `resource:*` = every action on a resource) and has a **scope**: `global`, `tenant` or `any`. A user holds roles through **assignments** `{role, tenant?}`: global, or for one tenant. A tenant-scoped assignment grants its permissions only inside that tenant and never the global-only ones (`tenants:create|delete`, `proxies:*`, `users:*`, `roles:read|write`, `audit:verify`). A tenant the caller has no role in answers 404, not 403. Full model: [RBAC.md](RBAC.md).
- Permissions: `tenants:{read,create,delete,settings}`, `agents:{read,write,enroll,preview}`, `policies:{read,write,approve}`, `secrets:{read,write,rollback}`, `artifacts:{read,write}`, `proxies:{read,write}`, `users:{read,write}`, `roles:{read,write,assign}`, `audit:{read,export,verify}`, `tokens:manage`. Built-in roles (immutable): `platform-admin` (`*`, global), `tenant-admin`, `operator`, `approver` (tenant), `auditor`, `viewer` (any). Custom roles can be created, changed and deleted (not while assigned).
- Delegation: a holder of `roles:assign` in a tenant (the `tenant-admin`) manages assignments of that tenant only, and can only grant permissions they hold there.
- The last active holder of a global `*` cannot be deleted, deactivated or demoted.
- Policy lifecycle: with `approval_required` on a tenant, a new version is a draft (`live: false` in the upload answer) until submitted, approved by someone else and activated; without it, an upload goes live at once. The compiler uses `policies.active_version`. New tenants take the default of `DELBERT_APPROVAL_DEFAULT` (`true`/`false`, default `false`).
- Not done yet: SAML, LDAP/AD, captcha (Turnstile) after failures, WebAuthn ([ROADMAP.md](ROADMAP.md)).

## Content sources

Policies, artifacts and tenant settings can come from a repository instead of the API ([CONTENT.md](CONTENT.md)). Layout: `tenants/<tenant>/{tenant.yaml, policies/<name>.yaml, artifacts/<name>}`; everything else at the top level (README, CI files) is ignored, anything unknown under `tenants/` is an error. A source is a `directory` (a folder under `DELBERT_CONTENT_DIR`; platform only) or `git` (`https://` remote, optional user and access token sealed in the database; `http://` and `file://` only in development/air-gapped setups). It belongs to the platform (may touch any tenant) or to one tenant (only that tenant, and only if `DELBERT_CONTENT_ALLOW_TENANT_GIT` is on for git). A sync reads the snapshot, validates all of it (one bad item rejects everything and applies nothing), diffs it against what the source applied last, and applies through the normal paths: policies become new immutable versions (drafts when the tenant requires approval, authored by `source:<name>@<revision>`), artifacts new artifact versions, `tenant.yaml` sets `approval_required` (never off from a tenant-owned source). Removed items are reported and, only with `prune`, deactivated (artifacts just lose their owner). Items a source applied are **read-only in the API** (409 naming the source). `POST .../sync` (also from a CI job with a scoped token), `poll_secs` (at least 30) and a background poller trigger syncs; git is the `git` program on the Core host with fixed arguments, no shell, hooks off, a private HOME, no prompts, a timeout, and the token passed through the environment. Verified against a local git server (Forgejo 11) with a private repository and a token. Since 2026-11-01 a repository can use the richer layout of [REPOSITORY.md](REPOSITORY.md) (policies, files, templates and variables per tenant, group and host; variables are owned by the source like policies; `target.agents`), and a source flagged `writable` can be edited from the console (see the three `content/sources/{n}` endpoints below).

## Endpoints

| Method and path | Permission | Purpose |
|-----------------|------------|---------|
| `GET /healthz` | public | Liveness and database reachability |
| `GET /v1/ca` | public | The CA certificates of the installation (PEM). A certificate is not a secret; an agent enrolling with `--ca-sha256` fetches it here and keeps only the one with the pinned fingerprint |
| `POST /v1/auth/login`, `POST /v1/auth/mfa`, `POST /v1/auth/logout`, `GET /v1/me` | public / pending / any session | Session handling |
| `POST /v1/me/mfa/enroll|confirm|disable`, `GET/DELETE /v1/me/sessions` | any session | Own MFA and sessions |
| `GET/POST /v1/sso/providers`, `GET/PUT/DELETE /v1/sso/providers/{name}`, `POST .../test` | `sso:read` / `sso:write` (global) | OIDC providers and group mappings; `test` runs discovery |
| `GET /v1/auth/sso/providers`, `GET /v1/auth/sso/{p}/login`, `GET /v1/auth/sso/{p}/callback`, `POST /v1/auth/sso/exchange` | public | SSO login |
| `DELETE /v1/users/{u}/mfa`, `DELETE /v1/users/{u}/sessions` | `users:write` | Reset MFA / revoke sessions of a user |
| `GET/POST /v1/users`, `PUT/DELETE /v1/users/{username}` | `users:read` / `users:write` | Users (password, active, `assignments`) |
| `GET/POST /v1/roles`, `PUT/DELETE /v1/roles/{name}` | `roles:read` (or `roles:assign` in a tenant) / `roles:write` | Roles (`permissions`, `scope`) |
| `GET /v1/tenants/{t}/assignments`, `PUT .../assignments/{username}` | `roles:assign` in the tenant | Delegated administration: who holds which role in the tenant; set a user's roles there. An assignment synchronized from an SSO group carries `source` (the provider); a `PUT` only sets the manual ones and leaves those alone |
| `POST /v1/tenants`, `GET /v1/tenants` | `tenants:create` (global) / `tenants:read` | Tenants (the list is limited to reachable tenants) |
| `DELETE /v1/tenants/{t}` | `tenants:delete` (global) | **Archives** the tenant (migration `0018`): refused with 409 while it has agents; revokes its enrollment keys, tenant-scoped API tokens and role assignments, stops its tenant-owned content sources; the tenant vanishes from every API and its name stays reserved. Audit events and policy versions are append-only and are kept |
| `GET /v1/stream` | any session | Server-Sent Events: `data: {"kind": "audit" \| "report" \| "resync"}` when something the caller may see changed (tenant-scoped; nothing about the content). Fed by PostgreSQL `LISTEN/NOTIFY` after commit; a comment line every 15 s keeps it open |
| `GET /v1/overview?stale_secs=` | `agents:read` (tenant-scoped) | Totals and the agents needing attention in one query: `tenants`, `agents`, `compliant`, `drifted`, `silent` (no report for `stale_secs`, default 600), `attention` (at most 20, drifted first), `certificates` (`total`, `expiring`, `expired`, `error` of the inventory) |
| `GET /v1/permissions` | same gate as the role list | Every permission with `global_only`, for building roles |
| `POST/GET /v1/tenants/{t}/agents` | `agents:write` / `agents:read` | Create / list agents (`name`, `groups`; list includes the last report and the host facts the agent reported: `facts` {`os_family`, `distribution`, `os_version`, `kernel`, `hostname`, `domain`, `ips`}, `facts_at`; migration `0022`, informational, removed with the agent) |
| `PUT/DELETE /v1/tenants/{t}/agents/{a}` | `agents:write` | Change groups / delete |
| `POST/GET /v1/tenants/{t}/enrollment-keys`, `DELETE .../{id}` | `agents:enroll` | Enrollment keys: expiring, limited uses, revocable; the key is shown once |
| `POST/GET /v1/proxies`, `DELETE /v1/proxies/{name}` | `proxies:write` / `proxies:read` (global) | Branch-office proxies ([PROXY.md](PROXY.md)): create (one-time key), list (agents, last seen), delete (refused while agents are assigned) |
| `POST /v1/proxies/enroll` | the proxy\'s one-time key | Proxy enrollment: CSR in, certificate (client and server) out |
| `POST /v1/proxy/enroll-agent`, `GET /v1/proxy/{site}/artifacts/{tenant}/{name}` | proxy proof | Used by a proxy for its agents: enrollment relay, artifact fetch |
| `POST /v1/enroll` | the enrollment key | Agent enrollment: CSR + age public key in, certificate + CA + signing keys out |
| `GET /v1/tenants/{t}/secrets`, `GET .../secrets/{name}` | `secrets:read` | Secret metadata, never values: `kind` (`opaque`, `password`, `tls`, `ssh_key`), `description`, `labels`, `current_version`, `versions`, `expires_at`, `rotate_every_days`, `rotation_due`, updated by/at; the single secret adds `history` (version, author, time, derived metadata: subject, SANs, issuer, `not_after`, SHA-256 and chain of a `tls` value) ([CERTIFICATES.md](CERTIFICATES.md) part 1) |
| `PUT /v1/tenants/{t}/secrets/{name}` | `secrets:write` | Body `{value?, kind?, description?, labels?, expires_at?, rotate_every_days?}`; a value is a new version (at most 5 kept, 64 KiB), metadata alone changes no version. `tls`: PEM leaf, chain in order, PKCS#8 key matching the leaf; `expires_at` comes from the leaf. 201 for a new secret, else 200; audited `secret.set` / `secret.update` |
| `POST .../secrets/{name}/generate` | `secrets:write` | Body `{length 8-256, alphabet: alnum\|hex\|base64url\|printable}`: the Core makes a `password` value (OS random, no modulo bias); nobody sees it |
| `POST .../secrets/{name}/rollback` | `secrets:rollback` | Body `{version}`: that kept version becomes the current one (a new version with its value); 404 unknown version, 409 already current |
| `GET .../secrets/{name}/usage` | `secrets:read` | Policies that ask for it (`spec.secrets` or `copy.content_secret`), ACME issuers that name it, and the agents that received it with the version they received last |
| `POST .../secrets/{name}/import` | `secrets:write` | Body `{pem}` or `{pkcs12 (base64), password}`: a certificate and its key from elsewhere (PKCS#8, PKCS#1 or SEC1 key; certificates in any order), stored as a new version of a `tls` secret, normalized (leaf, chain in order, PKCS#8 key). 409 for a secret the Core renews ([CERTIFICATES.md](CERTIFICATES.md) part 4) |
| `GET\|PUT\|DELETE .../secrets/{name}/acme`, `POST .../acme/renew` | `secrets:read` / `secrets:write` | Central issuance: body `{issuer, domains, key_type: ecdsa-p256\|ecdsa-p384, renew_before_days 1-180}`; the Core orders the certificate with DNS-01 through the issuer's DNS settings and renews it (each certificate a new version). `GET` adds the state (`pending`, `failures`, `last_error`, `next_attempt`, `last_issued_at`); `renew` orders now (202); `DELETE` stops renewing (the secret stays). 409 when the secret has another kind. Audited `secret.acme_set`, `secret.acme_renew`, `secret.acme_delete`, `secret.acme_failed` |
| `DELETE /v1/tenants/{t}/secrets/{name}` | `secrets:write` | Deletes the secret with every version (and its ACME settings) |
| `PUT /v1/tenants/{t}/artifacts/{name}`, `GET .../artifacts` | `artifacts:write` / `artifacts:read` | Immutable artifact versions (64 MiB at most); same content is a no-op |
| `DELETE /v1/tenants/{t}/artifacts/{name}`, `DELETE /v1/globals/artifacts/{name}` | `artifacts:write` / `globals:write` | Retire an artifact: its versions stay in history (a tombstone, migration `0037`), the name leaves the lists and the catalog; a later upload starts a new version. `409` while an active policy (`artifact://<name>` in its live version) or a delivery still uses it and no other copy takes its place (a tenant copy that hides a global one may always go; a global one counts only for tenants without their own). With approval on: `202` and a change request (`op: delete`) |
| `PUT /v1/globals/artifacts/{name}`, `GET /v1/globals/artifacts` | `globals:write` / `globals:read` | Shared artifacts, inherited by every tenant (same rules as tenant artifacts). `GET /v1/tenants/{t}/artifacts` lists the tenant's own and the inherited ones (`origin`, `shadows_global`) |
| `GET /v1/globals/variables`, `PUT\|DELETE /v1/globals/variables/{name}` | `globals:read` / `globals:write` | Shared variables; body `{value, locked}`. With global approval on: `202` and a change request |
| `GET\|PUT /v1/globals/settings` | `globals:read` / `globals:write` (off: `globals:approve`) | `{approval_required}`: changes to global artifacts and variables need a second person |
| `GET /v1/globals/changes[?state=]`, `GET /v1/globals/changes/{id}[/content]` | `globals:read` | Change requests on globals, newest first (paged) |
| `POST /v1/globals/changes/{id}/approve\|reject\|withdraw` | `globals:approve` (withdraw: the requester) | Approve applies the change; never by the requester; reject needs `{comment}` |
| `GET /v1/tenants/{t}/changes[?state=]`, `GET /v1/tenants/{t}/changes/{id}` | `policies:read` | Change requests on the tenant's artifacts and variables ([RBAC.md](RBAC.md) "Change requests") |
| `GET /v1/tenants/{t}/changes/{id}/content` | `artifacts:read` | The proposed artifact content |
| `POST /v1/tenants/{t}/changes/{id}/approve\|reject\|withdraw` | `policies:approve` (withdraw: the requester) | As for globals |
| `GET\|POST /v1/users/{u}/tokens`, `DELETE /v1/users/{u}/tokens/{id}` | `users:read` / `users:write` | Tokens of a user; creating one only for a service account ([RBAC.md](RBAC.md) "Service accounts") |
| `GET /v1/tenants/{t}/variables`, `PUT\|DELETE .../variables/{name}?scope=tenant\|group\|agent&target=` | `policies:read` / `policies:write` | Tenant, group and agent layers (plus the inherited shared ones in the list); 409 when a higher layer locked the name |
| `GET /v1/tenants/{t}/deliveries`, `GET\|PUT\|DELETE .../deliveries/{name}` | `policies:read` / `policies:write` | Configuration deliveries (migration `0021`): body `{agent, secrets[], files[]}`. The name is the environment: the variables of the group of that name are delivered. `agent` is the enrolled identity (the Operator) allowed to fetch it; audited as `delivery.set` / `delivery.delete` |
| `GET /v1/agent/{t}/{agent}/deliveries/{name}` | agent proof (`Authorization: Delbert-Agent`, kind `delivery`, body = the delivery name) | The bundle `{version, variables, files, sensitive}`: variables resolved over global, tenant and group layers (strings as they are, other values as compact JSON); files = latest artifacts as UTF-8 text (256 KiB each, 768 KiB total); sensitive = secrets re-encrypted (age, base64) to the fetching identity only. 404 for an unknown delivery or one that is not the caller's; 409 when a listed secret or file is missing (never a partial bundle) |
| `GET /v1/content/sources/{n}/files`, `GET .../file?path=` | `content:read` (scoped) | The file list (path, size, revision, `writable`, tenant) and one file (`utf8` or `base64`) of the source as the last sync left it (`?refresh=true` asks the remote first) |
| `POST /v1/content/sources/{n}/validate` | `content:edit` (scoped) | Body `{changes: [{path, content \| content_b64 \| delete}]}`; answers `{ok, errors}`: the problems the change would introduce in the repository, with the parser the sync uses. Writes nothing |
| `POST /v1/content/sources/{n}/commits` | `content:edit` (scoped) | Body `{message, changes}`. The source must be `writable` (409 otherwise). Git: pushes a **new branch** `delbert/<user>-<time>`, never the tracked branch; directory: writes in place. Validated first (422 naming the problems); 409 if nothing changed. Audited as `content.commit`. See [REPOSITORY.md](REPOSITORY.md) |
| `GET /v1/tenants/{t}/certificates?status=&agent=&name=&expiring_within_days=&limit=&after=` | `agents:read` | Certificate inventory from `tls_watch` and `certificate` reports (`source`), newest entry first (keyset by `id`, `X-Next-After`): path, names, issuer, serial, validity, `days_left`, `status` (`ok`, `expiring`, `expired`, `error`, `stale` after 24 h without a report) ([CERTIFICATES.md](CERTIFICATES.md)) |
| `GET /v1/tenants/{t}/acme-issuers`, `GET .../acme-issuers/{name}` | `secrets:read` | ACME issuers of the tenant: `directory`, `contact`, `allowed_domains`, `eab_kid`, `eab_secret` (the name of a tenant secret), `ca_pem`, `dns` (DNS-01 settings: `{provider: rfc2136, server, zone, tsig_name, tsig_algorithm, tsig_secret}` or `{provider: acme_dns, api, credentials_secret}`, the credentials named tenant secrets) ([CERTIFICATES.md](CERTIFICATES.md)) |
| `PUT /v1/tenants/{t}/acme-issuers/{name}`, `DELETE ...` | `secrets:write` | Create (201) or replace (200), delete (409 while it renews secrets centrally); audited (`acme_issuer.create`/`update`/`delete`). `directory` is `https://`; `allowed_domains` 1-100 lowercase names or `*.zone`; `eab_kid` and `eab_secret` together; `ca_pem` PEM certificates, 64 KiB; `dns.server` `host:port`, `dns.api` `https://`, `tsig_algorithm` `hmac-sha256` (default), `hmac-sha384` or `hmac-sha512`. Delivered to the agents whose `certificate` resources name it |
| `DELETE /v1/tenants/{t}/certificates/{id}` | `agents:write` | Forget an entry (audited `certificate.forget`); it comes back if an agent still reports it |
| `POST /v1/tenants/{t}/agents/{a}/remediation/force` | `agents:remediate` | Release the version an agent rolled back: body `{version, note}`; 409 unless the agent is quarantined at that version; signed into the agent's policy, audited (`remediation.force`). `DELETE` withdraws a force not yet obeyed. `GET .../agents` shows `remediation` and `force_pending`; `GET /v1/overview` counts `inconsistent` ([REMEDIATION.md](REMEDIATION.md)) |
| `POST /v1/agent/{t}/{agent}/events` | body `{proof, events}`, proof kind `event` over the `events` array | The HTTP twin of the bus subject `delbert.event.<t>.<a>` for agents without a bus connection (the Operator): same batch, same limits, same idempotent ingestion. Answers `{"stored": n}`, 401 on an invalid proof |
| `GET /v1/tenants/{t}/agents/{a}/variables`, `GET .../render` | `agents:preview` | Variables as the agent receives them, with their origin; templates rendered with secrets masked. See [POLICY.md](POLICY.md) "Variables" |
| `GET /v1/agent/{t}/{a}/artifacts/{name}?sha256=` | agent proof | Download by hash, authenticated with `Authorization: Delbert-Agent <base64 proof>` |
| `POST/GET /v1/tenants/{t}/policies` | `policies:write` / `policies:read` | Upload a policy YAML (`{"yaml": "..."}`, new immutable version) / list |
| `GET/POST /v1/tenants/{t}/resolutions`, `PUT/DELETE .../resolutions/{id}`, `POST .../resolutions/{id}/approve` | `policies:read` / `policies:write`; approve: `policies:approve`, not the author | Resolution records ([POLICY.md](POLICY.md) "Conflicts"): `{what, scope: agent\|group\|tenant, target, winner, reason, expires_at?}`, `state` `pending`, `active` or `expired`. Pending while the tenant requires approval (a change goes back to pending); pending records block switching approval off |
| `GET/PUT /v1/tenants/{t}/settings` `conflict_strategy` | `tenants:read` / `tenants:settings` | The tenant's default chain; absent on `PUT`: unchanged, `[]`: back to the Core's (`default_conflict_strategy`, read-only) |
| `GET/DELETE /v1/tenants/{t}/policies/{name}` | `policies:read` / `policies:write` | Latest version / deactivate (soft delete, history kept; activating any version brings it back) |
| `GET/PUT /v1/tenants/{t}/settings` | `tenants:read` / `tenants:settings` | Tenant settings: `approval_required`. Switching it off needs a global grant and no version waiting for approval |
| `GET .../policies/{name}/versions`, `GET .../versions/{v}` | `policies:read` | Versions with state (`draft`, `submitted`, `approved`, `rejected`), the live one, YAML and event history |
| `POST .../versions/{v}/submit`, `.../activate` | `policies:write` | Put a draft up for review / make an approved version live |
| `POST .../versions/{v}/approve`, `.../reject`, `.../rollback` | `policies:approve` | Review (the author and the submitter cannot, nobody is exempt; reject needs a `comment`) / go back to a previously approved older version |
| `GET /v1/tenants/{t}/agents/{a}/effective` | `agents:preview` | Compile the policies targeting the agent, resolve conflicts, sign: `{token, version, conflicts}` |
| `GET/POST /v1/content/sources`, `GET/PUT/DELETE .../{name}` | `content:read` / `content:write` (tenant-scoped; global for platform sources) | Content sources |
| `POST /v1/content/sources/{name}/sync` | `content:sync` | Sync now: `{revision, status (unchanged/applied/rejected/failed), changes[] with diffs, errors}` |
| `GET .../{name}/snapshots`, `GET .../snapshots/{id}` | `content:read` | History: every applied/rejected snapshot with its changes and diffs |
| `GET /v1/signing/keys` | `keys:read` (global) | Active / published / retiring signing keys and which agents know each |
| `GET /v1/pki/crl` | public | Certificate revocation list of the current CA (DER): agent and proxy certificates revoked by a deletion or superseded by a renewal ([ROTATION.md](ROTATION.md) "Revocation") |
| `GET /v1/pki/ca` | `keys:read` (global) | CA rotation: active, announced and retiring CAs; agents trusting each and certificates issued by each |
| `GET /v1/secrets/key`, `POST /v1/secrets/reseal` | `keys:read` / `keys:write` (global) | Secrets-key status and re-sealing of every sealed value |
| `POST /v1/proxies/{site}/renew` | the proxy's proof | Proxy certificate renewal with a new key |
| `GET /v1/audit` | `audit:read` (scoped) | Browse the trail, newest first. Filters `tenant`, `actor`, `action` (`policy.*` = prefix), `target`, `outcome`, `from`, `to` (unix seconds); keyset paging with `limit` (max 1000) and `before` = the `next` of the previous page. A tenant-scoped grant sees only its tenants' events |
| `GET /v1/audit/export` | `audit:export` (scoped) | Same filters, NDJSON oldest first, with `occurred_at_micros`, `prev_hash` and `hash` to recompute the chain offline / feed a SIEM. The export records itself (`audit.export`) |
| `GET /v1/audit/verify` | `audit:verify` (global) | Recompute the audit hash chain and check the signed anchors against it: `{events, first_bad, anchors, first_bad_anchor}` |
| `GET /v1/audit/anchors` | `audit:verify` (global) | The signed anchors of the chain, newest first (`?limit=`) |
| `GET /v1/audit/siem` | `audit:verify` (global) | State of the SIEM export and of retention: sink, `exported_through`, `lag`, `last_error`, `retention_days`, `pruned`, `pruned_through` |
| `POST /v1/audit/anchors` | `audit:verify` (global) | Anchor the chain head now (`null` if the newest anchor already covers it); audited as `audit.anchor` |

Errors are `{"error": "..."}` with 401, 403, 404, 409 (duplicate or in use), 422 (invalid input) or 503.

## Message bus (agents)

| Subject | Direction | Purpose |
|---------|-----------|---------|
| `delbert.notify.<t>.<a>` | Core to agent | "pull again" hint after policy, group, secret or artifact changes (no content) |
| `delbert.req.<t>.<a>.effective` | agent to Core, request/reply | Fetch the signed effective policy (`{token, version}` or `{error}`); payload is the agent's proof |
| `delbert.report.<t>.<a>` | agent to Core | `{proof, report}`; stored as the latest report of the agent |
| `delbert.event.<t>.<a>` | agent to Core (request/reply) | `{proof, events}` (at most 100, 256 KiB); each event is appended to the audit trail as `agent.<kind>`; the reply `{"stored": n}` acknowledges the batch. See "Agent audit events" below |
| `delbert.proxy.<s>.relay`, `.agents`, `.report`, `.event`, `.notify` | proxy to Core (and back) | relay of an agent request, the proxy's agent list, forwarded reports and event batches (acknowledged), "refresh" hint; see [PROXY.md](PROXY.md) |

Tenant and agent names contain no dots, so they are safe subject tokens.

### Agent audit events

The compliance report is a state view (the latest one replaces the previous). The **event log** is separate: after every cycle the agent says what it did, and the Core appends each event to the hash-chained audit trail (actor `agent:<tenant>/<agent>`, `target` = the resource, `details` = `{event_id, at, version, detail, subject, drift, duration_ms}`; `subject` is the verb and target (`copy /etc/app/db.conf`), `drift` the differences found before the correction, `duration_ms` the time the resource took (the last three only on resource events); `at` is the agent's clock, the trail's own timestamp is the Core's).

| Action | Outcome | When |
|--------|---------|------|
| `agent.resource.changed` | ok | a resource was changed (`detail` reads like `copy /etc/app/db.conf: content differs; corrected and verified in 12 ms`; names and attributes only, never values) |
| `agent.resource.failed` | failed | a resource failed; repeated only when the failure changes |
| `agent.policy.applied` | ok | a policy version was applied for the first time |
| `agent.policy.rejected` | denied | a policy was refused (signature, expiry, rollback); repeated only when the reason changes |
| `agent.events.dropped` | failed | the agent's spool overflowed and the oldest events were discarded |
| `agent.policy.rolled_back` | failed | a failed update was rolled back to the last known good policy (steps in `detail`) |
| `agent.remediation.failed` / `.stopped` / `.skipped` | failed / failed / denied | the rollback itself failed / services were stopped (`on_failure: stop`) / remediation was impossible (no last known good) |
| `agent.service.stop_forced` | ok | a service had to be killed (SIGKILL) because the policy allows it |
| `agent.delivery.applied` | ok | the Kubernetes Operator applied a delivery version to a namespace (`target` = `<namespace>/<binding>`; once per change of content) |
| `agent.delivery.failed` | failed | the Operator could not apply a delivery (once per distinct error) |

Delivery is **at least once**: the agent keeps events in a spool directory (one crash-safe file each, at most 2000) until the Core, or its site proxy, acknowledges them; a proxy keeps every batch (up to 5000) until the Core acknowledges. Each event carries an id chosen by the agent and a second delivery is dropped (`agent_event_ids`, migration `0019`). The batch proof (kind `event`) covers the whole `events` array, so a proxy cannot alter or add events; a proxy forwards only for its own agents, and batches older than 30 days are refused. A Core outage does not lose events; losing an agent's spool directory loses only what was not delivered yet. Limits: an agent may add 1000 events per hour (the rest of a batch is acknowledged and dropped, with a warning in the Core log), details are cut at 500 characters. Browse them with `GET /v1/audit?action=agent.*` (note: `agent.enroll` and `agent.renew`, written by the Core, match too).

Security layers: (1) NATS requires TLS with a client certificate issued by the Delbert CA; (2) an **authorization callout** served by the Core (`bus_auth.rs`) reads the identity from the certificate, checks that it is still the one on record and returns a short-lived user JWT that confines the connection to its own subjects (below); (3) every request and report carries a proof (`delbert_pki::authn`: Ed25519 over kind, tenant, agent, timestamp, nonce and the hash of the canonical body) checked against the certified public key, valid for 60 seconds; (4) policies are signed; (5) secrets are encrypted to the target agent.

| Who | May publish | May subscribe |
|-----|-------------|---------------|
| agent `t/a` | `delbert.req.t.a.effective`, `delbert.req.t.a.renew`, `delbert.report.t.a`, `delbert.event.t.a` | `delbert.notify.t.a`, `_INBOX.t.a.>` (the agent uses that inbox prefix) |
| the Core | `delbert.notify.*.*`, `_INBOX.>` | `delbert.req.*.*.effective`, `delbert.req.*.*.renew`, `delbert.report.*.*`, `delbert.event.*.*` |

Anything else is refused by the NATS server (`Permissions Violation`). A certificate whose key is not the one on record (deleted agent, rotated key, forged name) is not authorized at all. Not done: encryption of the callout messages with an xkey (they travel inside the TLS-protected NATS connection), immediate disconnection on revocation (it takes effect within `DELBERT_NATS_SESSION_SECS`).

## Enrollment

1. An administrator creates an enrollment key (`POST .../enrollment-keys`); the installer receives the key, the Core URL and the CA certificate.
2. `delbert-agent enroll` (or `run` with the same settings in the environment) generates an Ed25519 identity key and an age key on the host, sends the CSR and the age public key over HTTPS (trusting only the provided CA), and stores certificate, CA, signing keys and metadata under `identity/` (private keys 0600).
3. The Core chooses the certificate subject itself (`CN=<agent>`, URI `urn:delbert:agent:<tenant>:<agent>`), counts the use, and audits the enrollment. A used-up, expired, revoked or unknown key all answer 401. An agent that is already enrolled answers 409 until it is deleted.
4. **Revocation.** Deleting an agent refuses its requests, reports and downloads at once, and NATS stops authorizing it: its open connection ends when its session expires (at most `DELBERT_NATS_SESSION_SECS`), and it cannot reconnect.
5. **Renewal with key rotation.** When less than a third of its certificate's life is left (or `DELBERT_RENEW_BEFORE_SECS`), the agent generates a NEW key and a CSR and sends them on `delbert.req.<t>.<a>.renew`, proven with the current key. The Core certifies the new key, keeps the previous one valid only until a request signed with the new one is seen (a lost reply never locks an agent out), and audits `agent.renew`. The agent installs key and certificate atomically (interrupted installs are completed at start), then reconnects. Renewals are at least an hour apart.

## Secrets and artifacts

- A policy lists the secret names it needs (`spec.secrets`); values live only in the secret store, sealed with the Core key. When a policy is issued the Core decrypts them and encrypts each to the target agent's age key. The agent decrypts at apply time and exposes them to templates as `secrets.*` (or writes one as a file: `copy.content_secret`); they are never logged, reported or audited. A missing secret is reported in `conflicts`. Each issue records which agent received which version (`secret_issues`, audited `secret.issued` once per agent and version, not per poll).
- `artifact://<name>` references are pinned: the signed policy carries the SHA-256 and size of the version in use, the agent downloads it over HTTPS by hash, verifies it, keeps it in a content-addressed cache and refuses any other content. A missing artifact leaves out the resource that needs it (and its dependents). Changing an artifact or a secret bumps the policy version.

## Database

Migrations run as the schema owner. The Core runs as a login role that is a member of `delbert_app`, which can read and write everything except `UPDATE`/`DELETE`/`TRUNCATE` on `audit_events` and `policy_versions`. Create the login role yourself (development: `deploy/dev/postgres-init.sql`).

## Behaviour worth knowing

- Policies are validated on upload (schema, resource rules, `metadata.tenant` must match the URL). `target.when` is rejected for now so that a conditional policy never applies everywhere by mistake.
- A policy targets an agent when `target.groups` is empty or intersects the agent's groups.
- `effective` ids are namespaced `<policy>/<resource id>`. The version of the signed policy increases only when the compiled content changes, so repeated pulls are idempotent and agents can apply their anti-rollback rule.
- Conflicts follow [ABSTRACT.md](ABSTRACT.md) §3: identical declarations merge; different ones are resolved by the strategy chain; unresolved ones are left out (together with their dependents) and reported in `conflicts`. Strategies `specificity`, `priority`, `error`; policy and resource settings; resolution records ([POLICY.md](POLICY.md) "Conflicts").
- Every write, login (including failures) and every new issued version is appended to the hash-chained audit trail inside the same transaction.

## Paging

`GET /v1/tenants/{t}/agents` is the list that grows with the fleet: it is ordered by name and takes `?limit=` (1 to 10000) and `?after=<name>`. The body stays a plain array; when more agents exist the response has the header `X-Next-After`, the value to pass as `after` for the next page. Without `limit` the cap of 10000 applies (and the header says when it cut), so the list is never unbounded. `GET /v1/tenants/{t}/policies` pages the same way (by name).

The histories are paged newest first by their number: `GET .../policies/{name}/versions` (by version) and `GET /v1/content/sources/{name}/snapshots` (by id; 200 per page unless `limit` says otherwise) take `?limit=` and `?after=<number>` and return the rows *older* than `after`; `X-Next-After` carries the number of the last row when older rows exist. `GET /v1/audit` has its own keyset paging (`before`, `next`). The other lists hold administrative objects (tenants, users, roles, sources, providers...) and are returned whole.

Filters: the agents list takes `group=<name>` and `compliant=true|false` (an agent that never reported matches neither); the policies list takes `active=true|false`. Filters combine with paging. The console follows `X-Next-After` to the end of a list it shows whole (1000 rows per request).

## Warnings on a policy save

`POST /v1/tenants/{t}/policies` and `POST .../policies/validate` return `warnings`: a list of sentences, empty when there is nothing to say. Today they are about variables: a `vars.<name>` read by a template or by a `when` that some targeted agent would not have (up to 200 targeted agents are checked; the policy's `spec.vars`, the template's own `vars` and the shared, tenant, group and agent layers count as defined), a template artifact that does not exist yet, a template that does not parse. They never stop a save: a variable can be created after the policy, and until then the resource fails on the agents named in the warning.
