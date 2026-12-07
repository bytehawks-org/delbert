# Delbert - Secrets v2 and certificate delegation

Design (written 2026-12-07, approved by the owner the same day); the order is in [PLAN.md](PLAN.md) phase 2.8. **Implemented:** part 5 (`tls_watch`) and part 6 (inventory and alerts), 2.8 (b), on 2026-12-07, with the differences noted in those parts. The rest is design. Delbert stays **without a public CA**: the internal PKI ([ROTATION.md](ROTATION.md)) only identifies Delbert's own components. Certificates for the services on the endpoints (web servers, mail, LDAP, databases...) come from an external CA, preferably through ACME (RFC 8555), and Delbert's job is to **delegate** their issuance and renewal to the endpoints, to deliver them where they are needed and to know at every moment what is installed and when it expires.

## Why now

- The maximum lifetime of a public TLS certificate goes down to 200 days (2026-03-15), 100 days (2027-03-15) and 47 days (2029-03-15) (CA/Browser Forum ballot SC-081). Manual renewal stops being an option.
- Let's Encrypt no longer sends expiry e-mails (since 2025-06): somebody else has to watch expiry.
- Today a certificate can reach a host only as a tenant secret rendered by a `template`: no versions, no expiry, no inventory, no renewal.

## Constraints (from `CLAUDE.md`)

| Constraint | Consequence for this design |
|------------|-----------------------------|
| Core and Proxy never execute commands on managed systems | ACME on an endpoint runs **in the agent**; the Core may talk to a CA and a DNS API itself (that is not acting on a managed system), never to the endpoint other than through policies |
| Agent outbound-only, idempotent, no non-reconstructible local state | the certificate and the key on disk *are* the state; a lost ACME account key is replaced by a new account; no challenge server stays open between runs |
| Policies are signed, sensitive fields encrypted per agent | issuer configuration (directory, EAB, DNS credentials) reaches the agent inside the signed effective policy, the credentials as secrets sealed to that agent |
| `command` disabled by default | the certbot path does **not** need `command`: certbot runs from its own systemd timer, Delbert only configures it and watches the result |
| Files replaced crash-safely | certificate and key written with `fsutil::replace_file`, key first, so a crash never leaves a new certificate with an old key |
| Every element has CRUD, Swagger, EN/IT | issuers, certificates in the inventory, secrets of every kind: API + console pages + translations |

## Overview

```mermaid
flowchart LR
  subgraph Core
    ISS[ACME issuers<br/>CRUD, per tenant]
    SEC[(Secrets v2<br/>versions, kinds, expiry)]
    INV[(Certificate inventory)]
    ALR[Expiry and failure alerts<br/>console, audit, SIEM]
    CEN[Mode B: central ACME<br/>DNS-01 only]
  end
  subgraph Endpoint agent
    A[Mode A: verb certificate<br/>key made on the host]
    W[Mode C: verb tls_watch<br/>reads only]
    H[handler, e.g. reload nginx]
  end
  CA[(External ACME CA)]
  ISS -- signed policy --> A
  A <-- HTTP-01 / DNS-01 --> CA
  CEN <-- DNS-01 --> CA
  CEN --> SEC
  SEC -- sealed to each agent --> A
  A --> H
  A -- report --> INV
  W -- report --> INV
  INV --> ALR
```

Three modes, one inventory:

| Mode | When | Private key | Where ACME runs |
|------|------|-------------|-----------------|
| **A - agent ACME** (verb `certificate`) | default: one host, its own names | made on the host, never leaves it | agent |
| **B - central** (secret of kind `tls`, issued by the Core) | wildcard names, the same certificate on several hosts (load balancer, cluster), hosts without access to the CA, certificates bought elsewhere (import) | made by the Core, sealed at rest, re-encrypted to each target agent | Core (DNS-01 only) or none (import) |
| **C - external tool** (certbot, acme.sh, win-acme...) | existing hosts, customer's choice | stays on the host | the tool, on its own timer |

## Part 1 - Secrets v2

The certificate work needs a better secret store first; it is useful on its own.

| Feature | Design |
|---------|--------|
| Versions | `secret_versions (tenant_id, name, version, ciphertext, created_by, created_at)`, immutable like `policy_versions`; `secrets` keeps metadata and `current_version`. `POST .../secrets/{n}/rollback {version}`. Old versions are kept up to `retain_versions` (default 5), then deleted (audited). |
| Kinds | `opaque` (today), `password` (generated), `tls` (certificate chain + key, parsed and checked at upload: key matches the leaf, chain in order), `ssh_key`. The kind decides validation and which metadata is derived. |
| Metadata | `description`, `labels`, `expires_at` (derived for `tls`, declared for others), `rotate_every` (a reminder, never an automatic change except for `password` when asked). Metadata is readable; values never are. |
| Generated secrets | `POST .../secrets/{n}/generate {length, alphabet}`: the Core makes the value, nobody sees it, the policy uses it. |
| Secret as a file | `file` gets `content_secret: <name>` (and `content_secret_field: cert \| key \| chain \| fullchain` for `tls`): written with owner/mode by `replace_file`, diff masked, no template needed. |
| Usage | `GET .../secrets/{n}/usage`: policies that ask for it and the agents that received which version (from the issue records, below). |
| Delivery audit | today the Core does not record which agent received which secret. New: one `secret.issued` record per (agent, secret, version) when an effective policy with that version is issued; not one per poll. |
| Alerts | `secret.expiring` (thresholds per tenant, default 30/14/7 days) and `secret.rotation_due` events: audit trail, console badge, SIEM sink ([PLAN.md](PLAN.md) 2.3). |
| RBAC | `secrets:read` (metadata), `secrets:write`, new `secrets:rollback`; with tenant four-eyes on, a new version of a secret used by an approval-gated policy goes through approval ([PLAN.md](PLAN.md) 2.5). |

Limits kept: 64 KiB per value, write-only API, age sealing with reseal, external providers (OpenBao...) stay optional ([ROADMAP.md](ROADMAP.md)).

**As built** (2.8 a, migration `0035`, `secrets.rs`): versions in `secret_versions`, sealed like before and covered by reseal; retention is a constant 5 (not a setting), pruning is part of the write audit. A rollback is a new version with the old value (the history never goes back). Kinds `opaque`, `password` (also from `generate`), `tls`, `ssh_key`; a `tls` key must be PKCS#8 (`openssl pkcs8 -topk8 -nocrypt`). `labels` are stored and shown, not yet used for selection. Alert thresholds are shared with certificates (`DELBERT_CERT_ALERT_DAYS`), not per tenant; `secret.expiring`, `secret.expired` and `secret.rotation_due` are raised once per threshold and version by the hourly certificate job. Delivery records: one row per agent and secret (the last version received) in `secret_issues`, and a `secret.issued` audit event the first time an agent gets a version; the console preview of an effective policy counts as an issue (it signs one). Not recorded: deliveries to the Operator (`deliveries.rs`). Not done: four-eyes for new secret versions (2.5 covers artifacts and variables only), automatic rotation of `password` secrets.

## Part 2 - ACME issuers (Core)

A tenant object, CRUD at `/v1/tenants/{t}/acme-issuers/{name}`, console page, Swagger:

```yaml
name: letsencrypt
directory: https://acme-v02.api.letsencrypt.org/directory
contact: [mailto:pki@example.com]
eab: { kid: foo, hmac_secret: acme-eab }    # secret name; CAs that require External Account Binding
preferred_chain: null
allowed_domains: [example.com, "*.example.com"]   # policy names outside this list are refused at save
challenges: [http-01, dns-01]
dns: { provider: rfc2136, server: 192.168.10.53:53, zone: example.com, tsig_secret: dns-tsig }
```

- `allowed_domains` makes the issuer a **delegation boundary**: a tenant administrator decides which names agents may request; a policy author cannot ask for other names. Checked at policy save and again on the agent.
- The directory URL must be `https`. Staging directories are allowed (and recommended for the first run).
- Candidate CAs: Let's Encrypt, and the European CAs with an ACME endpoint (to verify per CA before documenting it: HARICA, Actalis). EAB covers the commercial ones.
- An issuer is a shared (global) object too, overridable per tenant, like artifacts and variables.
- **As built** (2.8 c, migration `0033`, `acme_issuers.rs`): tenant issuers only, CRUD at `/v1/tenants/{t}/acme-issuers/{name}` with `secrets:read` / `secrets:write`, audited, console card on the tenant page. Fields `directory`, `contact`, `allowed_domains`, `eab_kid` + `eab_secret` (the name of a tenant secret), `ca_pem` (a private ACME CA: only these roots are trusted for the directory). Not done: shared (global) issuers (they would need the four-eyes path of globals), `preferred_chain`, `challenges`. `dns` came with 2.8 d (migration `0034`): `{provider: rfc2136, server, zone, tsig_name, tsig_algorithm, tsig_secret}` or `{provider: acme_dns, api, credentials_secret}`; it goes to an agent only with a `dns01` certificate of the issuer, with its secret; an RFC 2136 certificate outside `zone` is held back like a name outside `allowed_domains`. At save a policy gets a warning for a missing issuer or a name outside `allowed_domains`; at delivery such a resource is left out with a conflict (fail closed) instead of being refused at save, because the issuer may be created after the policy. Only the issuers the delivered resources use go into the effective policy (`acme`, part of the content hash: an issuer change is a new version).

## Part 3 - Mode A: the `certificate` verb (agent)

```yaml
- id: web-cert
  certificate:
    issuer: letsencrypt
    domains: [www.example.com, example.com]
    key: { type: ecdsa-p256 }            # ecdsa-p256 | ecdsa-p384 | rsa-2048 | rsa-3072 | ed25519 (only where the CA accepts it)
    challenge:
      http01: { webroot: /var/www/acme } # or: standalone: { port: 80 } (only while the run lasts)
      # dns01: {}                         # the issuer's DNS settings
    cert_path: /etc/ssl/delbert/web.crt  # leaf + chain (fullchain)
    key_path: /etc/ssl/delbert/web.key
    owner: root
    group: nginx
    mode: "0640"                          # the key; the certificate is 0644
    renew_before: 30d                     # ARI (RFC 9773) window wins when the CA offers it
    reuse_key: false
  notify: [reload-nginx]
```

**Check** (no network): drift when the files are missing, unreadable, the key does not match the certificate, the names differ, the issuer of the chain is not one the issuer object accepts (issuer DN of the intermediate, so a change of CA in the policy triggers a new order), or the certificate expires within `renew_before`. No drift: nothing is requested, so repeated runs never touch the CA's rate limits.

**Apply:**
1. Key pair made on the host (`rcgen`, already a dependency), unless `reuse_key` and the existing key matches.
2. ACME order with `instant-acme` (Apache-2.0, rustls): account key from the agent's data directory, made and registered on first use (losing it only means a new account; it is not state that needs a backup).
3. Challenge:
   - `http-01` webroot: token written under `<webroot>/.well-known/acme-challenge/` with `replace_file`, removed after the order.
   - `http-01` standalone: the agent listens on the port for the duration of the order only (refused if the port is busy).
   - `dns-01`: TXT record through the issuer's provider, removed afterwards; propagation checked against the zone's authoritative servers.
4. Key then certificate written with `replace_file`, owner and mode applied before the rename; handler notified.
5. Report: serial, not-before/not-after, names, issuer DN, SHA-256 of the leaf, ARI window. Never the key.

**Failures and backoff:** a failed order fails the resource (report + audit event `certificate.failed` with the ACME problem type); the next attempt waits with exponential backoff (5 min to 24 h). The backoff is computed from the time of the last failure reported to the Core (the Core echoes it in the effective policy metadata), so a reinstalled agent does not hammer the CA and no local state is needed.

**DNS providers**, in order: RFC 2136 with TSIG (BIND, PowerDNS, Knot: on-premise, no vendor), CNAME delegation to an `acme-dns` style zone (one narrow credential per name), then HTTP APIs of providers on demand (EU first: OVH, Hetzner, Infomaniak). One small trait `DnsSolver { present, cleanup }`, one module per provider, behind cargo features.

**Windows:** same verb, files under a drive path, private key ACL from `create_private_dir`; the certificate store (`Cert:\LocalMachine\My`) is a later option.

**Kubernetes:** out of scope for the Operator (cert-manager does this job in a cluster); documented as such.

**As built, DNS-01** (2.8 d, `delbert-agent/src/dns01.rs`): `dns01: {}` in the resource; wildcards allowed only there. RFC 2136: update over TCP signed with TSIG (`hickory-proto`, MIT/Apache-2.0; HMAC-SHA256/384/512), then the primary is asked until it serves every value (30 s at most), and the values are deleted after the order (a failed cleanup is a note, not a failure). The answer's TSIG is not verified (a forged success only makes the validation fail). The CA asks the zone's authoritative servers, so secondaries must follow the primary quickly (NOTIFY). acme-dns: the credentials secret is JSON keyed by domain, like certbot's `acmedns.json` (`{"example.com": {"username", "password", "subdomain"}}`; a wildcard uses its base name); acme-dns keeps the last two values, nothing is removed. The Core requires `https://` for the acme-dns API; the agent takes the URL from the signed policy. Not done: HTTP APIs of DNS providers, a propagation check against all authoritative servers.

**As built** (2.8 c, `delbert-agent/src/acme.rs`, [POLICY.md](POLICY.md) "Certificates"): HTTP-01 (`http01: {webroot}` or `{port}`), ECDSA P-256/P-384 keys only (no RSA, no Ed25519), no `reuse_key` (every order makes a new key), no ARI. The check covers missing files, key/certificate mismatch, key type, names and `renew_before`; the issuer-DN check (a change of CA forces an order) is not done: changing the issuer's directory does not reissue until renewal is due. The backoff memo stays in the agent's state directory (`acme/backoff/`), not echoed by the Core: simpler, and losing it only means an earlier retry. No `certificate.failed` audit event yet: a failed order is a failed resource in the report. ACME over `instant-acme` 0.8 with a reqwest client (honours `HTTPS_PROXY`; `ca_pem` replaces the system roots). Tested against Pebble 2.10.3 ([TESTING.md](TESTING.md)): issuance through the agent's port, no order while nothing is due, a reissue for other names through a webroot, a name outside the delegation, the backoff.

## Part 4 - Mode B: central issuance and import

- `POST /v1/tenants/{t}/secrets/{n}/acme {issuer, domains, key}` creates or renews a `tls` secret through the Core, **DNS-01 only** (the Core cannot answer HTTP-01 for an endpoint). A renewal job in the Core runs it again inside the renewal window; each renewal is a new secret version, which reaches the agents like any secret change.
- Import: `PUT` of a `tls` secret with a PEM bundle (or PKCS#12 + password) for certificates bought elsewhere; same inventory and alerts.
- Distribution: a `file` with `content_secret: <name>` and `content_secret_field: fullchain | key`, plus a handler.

**As built** (2.8 e, migration `0036`, `tls_central.rs`, crate `delbert-acme`): the ACME client (account, order, DNS-01 through RFC 2136 or acme-dns) moved from the agent to the crate `delbert-acme`, used by both; the agent keeps HTTP-01. Central issuance is `PUT .../secrets/{n}/acme {issuer, domains, key_type, renew_before_days}` (not `POST`: the settings are kept and can be changed), with `GET` (state: pending, failures, last error, next attempt, last issue), `DELETE` (stops renewing, the secret stays) and `POST .../acme/renew` (now, whatever the expiry). The settings are checked like a `certificate` resource with `dns01` (issuer exists, names inside `allowed_domains` and the RFC 2136 zone); the order starts at once in the background, then a job every 5 minutes orders what is pending, missing or inside the window (default 30 days), leasing each row for 15 minutes so that two Cores never order the same certificate. A failure backs off 5 minutes doubling to 24 hours and is audited `secret.acme_failed` (outcome `failed`); a success is a new version (`secret.set`, actor `acme:<issuer>`). The Core's ACME account per tenant, issuer and directory is sealed in `acme_accounts` (covered by reseal). An issuer that renews secrets cannot be deleted (409), and a renewed secret cannot be imported over (409). Import is `POST .../secrets/{n}/import {pem | pkcs12 + password}`: PKCS#8, PKCS#1 (`RSA PRIVATE KEY`) and SEC1 (`EC PRIVATE KEY`, with its curve) keys, certificates in any order, PKCS#12 with AES or legacy 3DES/RC2 (`p12-keystore`, MIT/Apache-2.0); stored normalized (leaf, issuers in turn, PKCS#8 key; certificates outside the chain dropped). RSA keys of 2048 bits and more are accepted for imports (the Core and the agents order ECDSA only). Expiry alerts are those of the secret (`secret.expiring`). Console: the secret page has a "Central certificate (ACME)" card (state, renew, stop, settings) and an import card (PEM or a `.p12`/`.pfx` file); the secrets list marks secrets renewed by ACME. Not done: a `tls` secret in the certificate inventory page (its expiry is a secret alert), HTTP-01 central orders (by design).

## Part 5 - Mode C: certbot and other tools

Delbert does not run certbot. A policy installs and configures it, and the agent only watches:

```yaml
resources:
  - id: certbot
    package: { name: certbot, state: present }
  - id: certbot-cli-ini
    template: { src: artifact://certbot-cli.ini.j2, dest: /etc/letsencrypt/cli.ini, mode: "0644" }
  - id: deploy-hook
    file: { path: /etc/letsencrypt/renewal-hooks/deploy/reload-nginx, content: "#!/bin/sh\nsystemctl reload nginx\n", mode: "0755" }
  - id: watch-web
    tls_watch:
      paths: [/etc/letsencrypt/live/www.example.com/fullchain.pem]
      warn_before: 21d
```

- `tls_watch` is read-only: it reads certificate files (PEM/DER) and reports them to the inventory. It is **non-compliant** (not failed) when a certificate expires within `warn_before`, is already expired or is missing. It never changes anything and never runs anything.
- The first issuance (`certbot certonly`) stays a manual step or a `command` resource for hosts that enabled `command` locally; renewals come from the certbot package's own timer.
- Also useful without any tool: `tls_watch` on any certificate a host has (an appliance's certificate copied by hand, a Java keystore exported to PEM).
- **As built:** [POLICY.md](POLICY.md) "Certificates". `warn_before` takes `<n>d` or `<n>h`; a certificate not valid yet is drift too; in apply mode the drift is reported, nothing is applied, and the resource cannot notify. Tested with generated certificates (agent unit tests); certbot itself was not run.

## Part 6 - Inventory and alerts (Core)

- Table `certificates (tenant_id, agent_id, source, path_or_secret, serial, sha256, subject, sans, issuer, not_before, not_after, last_seen, status)`; `source` is `certificate`, `tls_watch` or `secret`. Updated from agent reports and from `tls` secrets; a row not reported for 3 cycles turns `stale`.
- API: `GET /v1/tenants/{t}/certificates?expiring_within=30d&status=...` (keyset-paged, filters), `GET /v1/certificates/summary` for the overview.
- Console: certificates page (filter by expiry, host, issuer, name), badge in the fleet overview, links to the agent and to the policy.
- Alerts: `certificate.expiring` (thresholds as for secrets), `certificate.failed`, `certificate.renewed` in the audit trail and the SIEM sink; nothing is sent by e-mail by the Core (the SIEM decides).
- **As built** (migration `0032`, `certinv.rs`): sources `tls_watch` and, from 2.8 c (migration `0033`), `certificate`. Every report that carries the inventory replaces the agent's rows: a path no longer reported leaves the inventory (its resource left the policy); a missing or unreadable file keeps the last certificate seen there with `error`. `status` is computed when read: `stale` after 24 hours without a report, then `error`, `expired`, `expiring` (within the widest threshold), `ok`. Thresholds are one setting for the installation (`DELBERT_CERT_ALERT_DAYS`, default `30,14,7`), not per tenant yet. An hourly job raises `certificate.expiring` / `certificate.expired` once per threshold (outcome `warning`, actor `system`); a renewal resets it and is audited as `certificate.renewed` by the agent. `DELETE .../certificates/{id}` forgets an entry (`agents:write`, audited). Read with `agents:read`; the overview counts `expiring`, `expired`, `error`. Console: the Certificates page and a dashboard card. Not done: `certificate.failed` (it belongs to the `certificate` verb), filters by issuer, per-tenant thresholds.

## Security notes

- The key of mode A never leaves the host; mode B keys are sealed like every secret and their delivery is recorded per agent.
- DNS credentials are the most powerful secret of the design (they can issue a certificate for any name in the zone): prefer `acme-dns` delegation or TSIG keys limited to `_acme-challenge` names; the Core hands them only to agents whose effective policy has a `dns-01` certificate.
- `allowed_domains` on the issuer is checked by the Core at save and by the agent before ordering: a compromised policy author cannot obtain certificates for foreign names through Delbert.
- The ACME account key is per agent, so revoking one agent does not touch the others.
- Crates: `instant-acme` (Apache-2.0), `x509-parser` (MIT/Apache-2.0), `rcgen` (already used), `hickory-proto` for RFC 2136 (MIT/Apache-2.0). All pure Rust, no `unsafe` in Delbert.

## Testing

- An ACME test server in containers: **Pebble** (Let's Encrypt's test CA, MPL-2.0) with `pebble-challtestsrv` for DNS-01; BIND or PowerDNS for RFC 2136. CI job like the existing PostgreSQL/NATS ones.
- Agent tests: check with expired, mismatched and missing files; apply against Pebble with HTTP-01 webroot and standalone; DNS-01 against the challenge test server; backoff after a refused order.
- Core tests: issuer CRUD and `allowed_domains`, `tls` secret parsing (wrong key, wrong order), inventory and alerts, central renewal against Pebble.

## Order of work

See [PLAN.md](PLAN.md) phase 2.8: secrets v2 first, then the inventory with `tls_watch` (it already serves certbot hosts), then the `certificate` verb with HTTP-01, then DNS-01, then the central mode.
