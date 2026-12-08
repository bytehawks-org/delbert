# Delbert - RBAC v2 and authentication

Design for the next iteration of access control, driven by the web frontend ([FRONTEND.md](FRONTEND.md)). Status: **OIDC single sign-on, cookie sessions, CSRF, TOTP MFA, throttling, tenant-scoped roles and permissions implemented** (migration `0010`, [API.md](API.md)); the approval workflow is implemented too (migration `0011`: submit/approve/reject/activate/rollback, no diff or preview yet); authentication hardening and tokens are still design. What exists today is described in [API.md](API.md) ("Authentication and RBAC").

## Where we are (v1)

- Local users (Argon2id), sessions of 8 hours (random token, only its SHA-256 stored), bearer token.
- Roles are lists of permission strings assigned **globally**; a user with `policies:write` can change the policies of every tenant.
- Ten coarse permissions: `*`, `read`, `tenants:write`, `agents:write`, `policies:write`, `secrets:write`, `proxies:write`, `effective:issue`, `audit:read`, `users:admin`. Built-in roles: `admin`, `operator`, `auditor`.
- Policy versions become active the moment they are uploaded (the compiler uses the latest version).
- No MFA, no login throttling, no SSO, no scoped API tokens, no way to browse the audit trail (only `GET /v1/audit/verify`).

## Goals of v2

1. **Tenant scope**: a role is assigned globally or for one tenant; every list and every action is filtered by what the caller may access.
2. **Finer permissions**: `resource:action`, so that "read" no longer means "read everything".
3. **Optional four-eyes approval of policies, per tenant** (NIS2-relevant separation of duties).
4. **Browser-grade authentication**: cookie sessions with CSRF protection, TOTP MFA, login throttling, then OIDC/LDAP.
5. **Non-interactive access**: scoped, expiring API tokens for CI/GitOps.
6. **Audit browsing** with the same scoping rules.

## Scopes

`user_roles` gains `tenant_id` (NULL = global). A grant is therefore *(user, role, scope)*. Authorization asks `can(user, permission, tenant?)`:

- allowed if the user holds the permission through a **global** assignment, or through an assignment scoped to that very tenant;
- permissions marked *global-only* (below) are never granted by a tenant-scoped assignment;
- list endpoints return only the tenants/agents/policies the caller can reach; an unreachable tenant looks like a missing one (404, not 403) to avoid probing.

Roles carry a `scope` (`global` or `tenant`): a role meant for tenants cannot be assigned globally by mistake, and a tenant admin may assign **tenant-scoped roles within their own tenant** (delegated administration) but nothing else.

## Permissions

| Permission | Meaning | Global-only |
|------------|---------|:-----------:|
| `tenants:read` | see a tenant and its settings | |
| `tenants:create`, `tenants:delete` | create / delete tenants | yes |
| `tenants:settings` | change tenant settings (e.g. approval policy) | |
| `agents:read` | list agents, reports, compliance | |
| `agents:write` | create, change groups, delete agents | |
| `agents:enroll` | create / revoke enrollment keys | |
| `agents:preview` | issue/preview the effective policy of an agent (today `effective:issue`) | |
| `content:edit` | edit the files of a `writable` content source from the console (commit to a new branch); tenant-admin and operator | |
| `agents:remediate` | release (force) the version an agent rolled back after a failed update, or withdraw the release; tenant-admin only | |
| `policies:read` | read policies, versions, diffs | |
| `policies:write` | create a version (a *draft* when approval is required, else it goes live) | |
| `policies:approve` | approve or reject a submitted version, roll back; approve or reject a tenant change request (artifacts, variables) | |
| `secrets:read` | secret metadata, versions (no values), usage | |
| `secrets:write` | set, generate, delete secrets | |
| `secrets:rollback` | make a kept version current again; tenant-admin | |
| `artifacts:read`, `artifacts:write` | list / upload artifacts | |
| `proxies:read`, `proxies:write` | list / manage proxies | yes |
| `globals:read`, `globals:write` | shared artifacts and shared variables (inherited by every tenant); `read` is in the built-in `viewer` and `auditor` | yes |
| `globals:approve` | approve or reject a change request on shared artifacts and variables; switch their approval off | yes |
| `users:read`, `users:write` | users, MFA reset, deactivation | yes |
| `roles:read`, `roles:write` | custom roles and assignments | yes (tenant admins assign only) |
| `audit:read` | browse the audit trail (scoped to the tenant for tenant grants) | |
| `audit:export` | export it | |
| `audit:verify` | recompute the hash chain | yes |
| `roles:assign` | assign roles inside a tenant, limited to permissions the assigner holds there (delegated administration) | |
| `tokens:manage` | create API tokens for oneself (always limited to own permissions) | |

`*` remains the wildcard of the built-in platform administrator. v1 permissions map onto these in the migration (`read` → all `*:read`, `policies:write` → `policies:write` + `policies:approve` for existing installations so that nothing breaks, `effective:issue` → `agents:preview`, `users:admin` → `users:*` + `roles:*`).

### Built-in roles

| Role | Scope | Permissions |
|------|-------|-------------|
| `platform-admin` | global | `*` |
| `tenant-admin` | tenant | everything tenant-scoped, including delegated role assignment; **not** `policies:approve` on its own submissions (see below) |
| `operator` | tenant | `*:read`, `agents:write`, `agents:enroll`, `agents:preview`, `policies:write`, `artifacts:write` |
| `approver` | tenant | `*:read`, `policies:approve` |
| `auditor` | global or tenant | `*:read`, `audit:read`, `audit:export` (no `secrets:write`, no writes at all) |
| `viewer` | global or tenant | `*:read` except audit |

Built-in roles stay immutable; custom roles are composed from the permissions above.

## Policy lifecycle and optional approval

Tenant setting `approval_required` (default for new tenants set by the platform configuration, `DELBERT_APPROVAL_DEFAULT`, initially `false`).

```text
approval_required = false :  upload ──────────────────────────────▶ active
approval_required = true  :  upload ─▶ submitted ─▶ approved ─▶ active
                                          └────▶ rejected
```

- **Four-eyes**: the approver must be a different user from the author (and from whoever last edited the version). This holds for platform administrators too; there is no silent override. An emergency path (`policies:emergency`, off by default, always audited with a mandatory reason) is the only exception and is part of the design review, not of the first release.
- **Active version pointer.** Policy versions stay immutable. A mutable `policies.active_version` says which one the compiler uses (today it uses the latest). Events (`submitted`, `approved`, `rejected`, `activated`, `rolled_back`) go to an append-only table `policy_version_events` with actor, comment and time, and into the audit trail.
- **Rollback** sets `active_version` to an earlier approved version, through the same approval rule.
- **Impact preview** (conflicts per agent, planned in [ROADMAP.md](ROADMAP.md)) is shown to the approver before approving.
- Switching `approval_required` on does not touch versions already active; switching it off while versions are *submitted* asks what to do with them (approve or reject all) instead of silently activating them.

## Change requests: artifacts and variables

Implemented (migration `0030`). The same tenant switch `approval_required` also gates the tenant's **artifacts and variables**; the platform switch `GET|PUT /v1/globals/settings {approval_required}` gates the **global** ones. With the switch on, a write through the API (`PUT` of an artifact, `PUT`/`DELETE` of a variable) is checked as usual and then filed as a change request: the answer is `202 Accepted` with the request, and nothing changes yet.

```
write ─▶ submitted ─┬─ approve (another person) ─▶ applied  (the change is made in the same transaction)
                    ├─ reject (comment required) ─▶ rejected
                    └─ withdraw (the requester)  ─▶ withdrawn
```

| Step | Tenant request | Global request |
|------|----------------|----------------|
| submit (the write itself) | `artifacts:write` / `policies:write` | `globals:write` |
| list, read, download the proposed artifact | `policies:read` (content: `artifacts:read`) | `globals:read` |
| approve, reject | `policies:approve`, not the requester | `globals:approve`, not the requester |
| withdraw | the requester | the requester |
| switch approval on / off | `tenants:settings` / global `tenants:settings` | `globals:write` / `globals:approve` |

- **Four eyes, no override**: the requester can never approve or reject their own request, administrators included. The applied change keeps the requester as author (`created_by`, `updated_by`); the audit trail records `change.submit`, `change.approve|reject|withdraw` and the change itself.
- **Checked twice**: at submission (name, size, value, constants above, content-source ownership) and again at approval, because the state may have changed in between; a request that can no longer be applied answers `409` and stays open, to be rejected.
- **Artifact content** goes to the object store at submission (content-addressed, unreferenced until approved), so the reviewer downloads exactly what they approve (`GET .../changes/{id}/content`). Uploading the same content as the latest version is still a no-op (`200`).
- **Requests are immutable**: only the decision fields change, once, from `submitted`; the database refuses any other update and every delete.
- Switching approval off is refused while requests are open (`409`).
- Content sources (`content.rs`) are not gated here: what they deliver is reviewed in the source (a merge request).
- API: `GET /v1/tenants/{tenant}/changes[?state=]`, `GET .../changes/{id}`, `GET .../changes/{id}/content`, `POST .../changes/{id}/approve|reject|withdraw {comment?}`; the same under `/v1/globals/changes`. Lists are paged (newest first, `limit`/`after`).

## Resolution records

A resolution record decides one policy conflict ([POLICY.md](POLICY.md) "Conflicts"). Writing one needs `policies:write`; when the tenant has `approval_required`, it is in force only after someone else with `policies:approve` approves it, and any change sends it back for approval. Creation, change, approval and deletion are audited (`resolution.*`).

## Service accounts

Implemented (migration `0030`). A user created with `POST /v1/users {username, service: true, assignments}` is a **service account**: no password (giving one, now or later, is refused), no interactive login (local, SSO or LDAP), no MFA. Its rights come from its role assignments, as for a person; it acts only through API tokens that an administrator issues:

- `POST /v1/users/{username}/tokens {name, permissions, tenant?, expires_in_days}` (`users:write`, not from a token): each permission must be held by the service account; the token is shown once.
- `GET /v1/users/{username}/tokens` (`users:read`) and `DELETE /v1/users/{username}/tokens/{id}` (`users:write`) work for any user, so an administrator can also revoke a person's token.
- Deactivating the account (`PUT /v1/users/{username} {active: false}`) stops all its tokens at once.
- A service account never counts as the last active administrator.

## Authentication

| Item | Decision |
|------|----------|
| Browser sessions | `HttpOnly; Secure; SameSite=Strict` cookie set by the frontend's backend-for-frontend; CSRF token (double submit) on unsafe methods; 8 h absolute, 30 min idle. Bearer tokens remain for API clients. |
| MFA | TOTP (RFC 6238) with hashed recovery codes; can be **required** per platform, per role or per tenant; mandatory for roles with global write permissions. WebAuthn later. |
| Login throttling | Counters per username and per IP with exponential delay and temporary lock, stored in the database; optional Turnstile/reCAPTCHA verification after the first failures (`CLAUDE.md`). Failures are audited without revealing whether the user exists. |
| Password policy | minimum length 12 (today), breached-password check optional, change on first login for bootstrap users. |
| SSO | OIDC (authorization code + PKCE); LDAP / Active Directory bind (see "Directory login"); SAML through an OIDC broker (see "SAML"). Claims or groups map to *(role, scope)* assignments. Local users can be disabled when SSO is on, except one break-glass account. |
| API tokens | table `api_tokens`: hashed, owner, optional tenant scope, **subset** of the owner's permissions, expiry (required), last-used, revocable; shown once. Service accounts are users of `kind = service` without password or interactive login (implemented, see "Service accounts"). |
| Sessions | listable and revocable by the user and by administrators; password change or deactivation revokes all (already true). |

### Directory login (LDAP / Active Directory)

A directory is an SSO provider of `kind: "ldap"` (migration `0039`): same `/v1/sso/providers` CRUD, same group mappings, `require_mapping`, provisioning and provenance (`source: "sso:<provider>"`) as OIDC. The browser posts a name and a password; there is no redirect.

```mermaid
sequenceDiagram
    participant B as Browser / API client
    participant C as Core
    participant D as Directory
    B->>C: POST /v1/auth/ldap/{provider}/login {username, password}
    C->>D: TLS (ldaps:// or StartTLS), bind as the service account
    C->>D: search user_base with user_filter ({username} escaped, RFC 4515)
    D-->>C: exactly one entry (id_attr, username_attr)
    C->>D: bind as that entry with the password
    C->>D: search group_base with group_filter ({dn}), as the service account
    C->>C: map groups to (role, scope), provision the account
    C-->>B: session (pending when the user has TOTP)
```

| Setting (`ldap`) | Default | Notes |
|------------------|---------|-------|
| `url` | required | `ldaps://host[:636]`, or `ldap://` with `start_tls: true`. Plain `ldap://` only with `DELBERT_COOKIE_INSECURE=true` (development) |
| `bind_dn`, `bind_password` | anonymous search | The service account that finds users and groups; the password is sealed like an OIDC client secret, write-only (absent on update: kept) |
| `user_base`, `user_filter` | -, `(&(objectClass=person)(uid={username}))` | Subtree search; must contain `{username}` |
| `username_attr` | `uid` | The account name in Delbert |
| `id_attr` | `entryUUID` | The stable identity (binary values as hex); a rename in the directory keeps the account |
| `group_base`, `group_filter` | none, `(&(objectClass=groupOfNames)(member={dn}))` | No `group_base`: the user has no groups. `{dn}` and `{username}` are escaped |
| `group_name_attr` | `cn` | The name the mappings use |
| `ca_pem` | system roots | Extra CA certificates for the directory's TLS certificate |

**Active Directory** (the console's "Add Active Directory" preset): `user_filter: (&(objectCategory=person)(objectClass=user)(sAMAccountName={username}))`, `username_attr: sAMAccountName`, `id_attr: objectGUID`, `group_filter: (&(objectClass=group)(member:1.2.840.113556.1.4.1941:={dn}))` (`LDAP_MATCHING_RULE_IN_CHAIN`: nested groups), `url: ldaps://<domain controller>` (AD wants LDAPS or StartTLS for binds). Use a dedicated read-only service account.

Rules:
- An empty password is refused before the directory is asked (an unauthenticated bind succeeds on many servers). A name with control characters is refused; filter values are escaped, so `*` or `)(uid=*` match nothing.
- The user search must find exactly one entry; a wrong password, an unknown or ambiguous name all answer `401` with the same message. No mapped group with `require_mapping`: `403`, and the roles from the previous login go.
- A directory that cannot be reached or whose certificate fails: `502` (not counted as a failed guess). Failed guesses count in the login throttle under `ldap:<provider>:<name>`; every outcome is audited as `auth.login`.
- **MFA:** directories do not do a second factor, so directory users follow the local MFA policy (`DELBERT_MFA`, TOTP enrolment), unlike OIDC users, for whom MFA is the provider's job.
- A local account with the same name is never adopted (as with OIDC). The provider's "Test" button binds as the service account and reads `user_base`.

### SAML (through an OIDC broker)

Delbert has no SAML code: no XML signature parsing in the Core, no C dependency, a smaller attack surface. A SAML identity provider (ADFS, Shibboleth, a SAML-only cloud IdP) is connected to an OIDC broker that Delbert already supports (Keycloak, Authentik, Dex with the SAML connector), and the broker is an ordinary OIDC provider in `/v1/sso/providers`.

```mermaid
flowchart LR
    U[Browser] -->|OIDC code + PKCE| C[Delbert Core]
    C -->|redirect| K[Broker realm<br/>Keycloak]
    K -->|SAML AuthnRequest| I[SAML IdP<br/>ADFS / Shibboleth]
    I -->|signed SAML response<br/>groups attribute| K
    K -->|ID token with groups| C
```

Keycloak, verified end to end by `tests/saml_broker.rs` (Keycloak 26.4):
1. Realm `delbert`, identity provider of type **SAML v2.0** with alias `corp`: the IdP's SSO URL, `Principal type: Subject NameID`, **Validate signatures on** with the IdP's signing certificate (or import the IdP metadata), `Sync mode: force`. At the IdP, register the broker as a service provider: entity ID `https://<keycloak>/realms/delbert`, ACS `https://<keycloak>/realms/delbert/broker/corp/endpoint`.
2. Mappers on the identity provider: **Attribute Importer** for `email`, `firstName`, `lastName` (so the first login needs no profile form); **Advanced Attribute to Group** per group Delbert should see (e.g. attribute `groups` = `ops` → group `/ops`).
3. Optional: in the `browser` flow, configure **Identity Provider Redirector** with default provider `corp`, so users go straight to the SAML IdP.
4. A confidential OIDC client `delbert` with redirect URI `<Core public URL>/v1/auth/sso/<provider>/callback` and an `oidc-group-membership-mapper` (claim `groups`, full path off).
5. In Delbert: `POST /v1/sso/providers` with `issuer: https://<keycloak>/realms/delbert`, the client, and the group mappings. MFA is the IdP's job, as for any OIDC provider.

## Data model changes (migrations 0010+)

- `roles.scope`, `user_roles.tenant_id` (+ unique on the triple), backfill of v1 data.
- `tenants.approval_required`, `tenants.settings jsonb`.
- `policies.active_version`, `policy_version_events` (append-only, `REVOKE UPDATE, DELETE` for `delbert_app` like the audit trail).
- `users.totp_secret` (sealed with the Core key), `user_recovery_codes`, `users.must_change_password`, `users.kind`.
- `login_attempts`, `api_tokens`.
- Optional: `audit_events.tenant_id` index and a search index for the audit browser.

## API changes

- Authorization helper `require(permission, tenant)` replaces `require(permission)`; handlers take the tenant from the path.
- `GET /v1/me` returns assignments with scopes, the effective permission set per tenant, MFA state.
- Roles and assignments: `GET/POST/PUT/DELETE /v1/roles`, `GET/PUT /v1/users/{u}/assignments`, tenant-level `GET/PUT /v1/tenants/{t}/assignments` for delegated admins.
- Approval: `POST /v1/tenants/{t}/policies/{name}/versions/{v}/submit|approve|reject|activate|rollback`, `GET .../versions`, `GET .../versions/{v}/diff?against=`.
- Tenant settings: `GET/PUT /v1/tenants/{t}/settings`.
- MFA: `POST /v1/me/mfa/enroll|confirm|disable`, `POST /v1/auth/mfa`.
- Tokens: `GET/POST/DELETE /v1/me/tokens`.
- Audit: `GET /v1/audit` with filters (tenant, actor, action, target, outcome, time range) and keyset pagination; `GET /v1/audit/export`.
- All list endpoints: keyset pagination (`limit`, `after`), `q` search and `sort` where meaningful.

## Tests to write first

- Matrix test: for every endpoint, a user with no grant, with a grant on another tenant, with the right tenant grant, and with a global grant.
- Four-eyes: author cannot approve, platform admin cannot approve their own submission, rollback needs approval when required, switching the setting is safe.
- MFA/throttling flows, token scoping (a token can never exceed its owner), CSRF rejection, migration of v1 roles.

## Open points

- Whether `tenant-admin` may disable `approval_required` for their own tenant (implemented: only a global grant, not configurable yet).
- The emergency path (`policies:emergency`) and who may hold it.
- Per-group scoping inside a tenant (e.g. an operator limited to agents of group `web`): deliberately out of v2, the data model leaves room for it.
