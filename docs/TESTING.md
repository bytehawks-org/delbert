# Delbert - Testing

## Automated tests

```sh
podman compose up -d postgres nats
podman run --rm --network delbert_default \
  -e DATABASE_URL=postgres://delbert:delbert-dev@postgres:5432/delbert \
  -e NATS_URL=nats://nats:4222 \
  -v "$PWD":/work:Z -w /work docker.io/library/rust:1 cargo test --workspace
```

- Unit tests: policy model, JCS, JWS, engine and verbs (file, copy, template, line_in_file, package and service with a fake command runner), compiler and conflicts.
- Integration tests (need PostgreSQL; `sqlx::test` creates a database per test): API, authentication, RBAC, audit chain, least-privilege DB role.
- NATS test (needs `NATS_URL`, skipped otherwise): notification, signed policy pull, reports.
- Directory login (`tests/ldap.rs`, needs Docker and `DELBERT_TEST_LDAP_IMAGE=osixia/openldap:1.5.0`): LDAPS and StartTLS with a private CA, group mapping, refusals (wrong or empty password, filter injection, no group), unknown CA, MFA policy, throttle.
- SAML through Keycloak (`tests/saml_broker.rs`, needs Docker and `DELBERT_TEST_KEYCLOAK_IMAGE=keycloak/keycloak:26.4`): a SAML IdP realm signs for a broker realm that is an OIDC provider of the Core; a scripted browser goes through the SAML login and a SAML group becomes a Delbert role.

## The repository editor (browser)

`web/e2e/repo-editor.spec.ts` drives Monaco in Chromium against a Core and the built console. The e2e stack has no git server, so it needs a source prepared by hand; it is skipped without `E2E_EDIT_SOURCE`:

```bash
# a git repository with the layout of deploy/repository-template, and a Core that can read it (file://)
git init -b main /tmp/ui-repo && cp -r deploy/repository-template/. /tmp/ui-repo/ && (cd /tmp/ui-repo && git add -A && git commit -m init)
# Core with DELBERT_CONTENT_ALLOW_FILE=true and DELBERT_CONTENT_ALLOW_TENANT_GIT=true, a tenant "acme", then:
#   POST /v1/content/sources {"name":"repo","kind":"git","location":"file:///tmp/ui-repo","tenant":"acme","writable":true}
#   POST /v1/content/sources/repo/sync
cd web && npm run build && WEB_SESSION_SECRET=<32 bytes base64url> WEB_INSECURE_COOKIES=true DELBERT_CORE_URL=http://localhost:8080 npx next start -p 3000 &
CORE_URL=http://localhost:8080 WEB_URL=http://localhost:3000 E2E_ADMIN_PASSWORD=... E2E_EDIT_SOURCE=repo E2E_EDIT_TENANT=acme npx playwright test e2e/repo-editor.spec.ts
```

Verified on 2026-11-01 (Chromium, Monaco 0.57, a Core built from the same tree, a `file://` git remote): the editor loads from the console's origin, a file is added, a wrong name is reported by the Core and blocks the commit, the corrected file is committed to a new branch, the audit records it, the axe audit is clean outside the editor widget and no CSP violation is raised. The Core side (tree, validation, commit to a new branch, review and merge, directory sources) is covered by `crates/delbert-core/tests/repository.rs`, which runs with the rest of the suite.

## The `container` verb against a real engine

Ignored by default. Needs `podman` and a local `docker.io/library/debian:13-slim`; rootless, touches only `delbert-test-*` containers and a temporary secrets directory (about a minute, most of it waiting for `sleep` to stop):

```bash
DELBERT_TEST_PODMAN=1 cargo test -p delbert-agent --test containers -- --ignored --nocapture
```

Verified on 2026-11-01 with Podman 5.7.0: created from variables and a secret file (not in `inspect`), recreated when a variable changes and when the secret rotates, repaired when the secret directory vanishes, stopped, removed with its secret files. Docker is not covered.

## Server + agents in containers (end to end, mutual TLS)

`compose.e2e.yaml` runs a Core "server" (PostgreSQL 17, NATS with mTLS and authorization callout, `delbert-core` image) and two agent containers that act as managed hosts (an agent changes its own container). Everything is encrypted and authenticated with a throw-away CA.

```sh
# 1. PKI and keys (kept in ./dev, git-ignored; development only, keys are chmod 644 for the containers)
delbert-pki --dir dev/pki init
delbert-pki --dir dev/pki issue-server nats --dns nats --dns localhost
delbert-pki --dir dev/pki issue-server core --dns core --dns localhost
delbert-pki --dir dev/pki issue-client core-nats
delbert-pki --dir dev/pki secrets-key
delbert-pki --dir dev/pki nats-issuer         # keys of the NATS authorization callout (issuer, xkey)
export E2E_NATS_ISSUER_PUBLIC=$(cat dev/pki/nats-issuer.pub) E2E_NATS_XKEY_PUBLIC=$(cat dev/pki/nats-xkey.pub)
delbert-sign keygen k1 --dir dev            # policy signing key (dev/k1.key)

# 2. images and server side
podman build --target core  -t localhost/delbert-core  .
podman build --target agent -t localhost/delbert-agent .
podman compose -f compose.e2e.yaml up -d --no-build postgres nats core

# 3. over the HTTPS API (https://core:8080, trust dev/pki/ca.pem): log in as admin
#    (password e2e-admin-password), create tenant "acme", a secret, an artifact, the policy
#    examples/e2e-baseline.yaml, and one enrollment key per agent; then
E2E_PSK_1=... E2E_PSK_2=... podman compose -f compose.e2e.yaml up -d --no-build --no-deps agent-1 agent-2
```

Scenarios run on 2026-10-23 (all passed):

| Scenario | Result |
|----------|--------|
| Core starts: migrations as owner, runtime role `delbert_rt`, bootstrap admin, NATS over mTLS, API over HTTPS | ok |
| Agents enroll unattended (key + CA), pull the signed policy over NATS and converge: package, files, a template rendered with a **secret** and an **artifact** (downloaded over HTTPS, hash verified) | agent-1/2 `compliant: true`; `db.conf` mode 0600 with the decrypted secret |
| Enrollment with a wrong key | refused (401), nothing created |
| Enrollment against a Core whose certificate is from another CA | refused (`BadSignature`), the key is not consumed |
| Client without a certificate against NATS | TLS handshake ends with `certificate required` |
| Secret in the database / in the signed policy / in the audit trail | only age ciphertext; no plaintext anywhere |
| Secret rotated through the API | agent updates the file in about 0.5 s (notification) |
| Delete agent-2 | its requests and reports are rejected and logged; its cached policy keeps being enforced locally |
| Audit chain after all of it | verifies |
| NATS authorization callout (the real server asks the Core about every connection) | Core, agent-1, agent-2 authorized; sessions limited to 60 s in this setup |
| `probe` example with agent-1's real identity: publish/request/subscribe on another agent's subjects, `delbert.notify.*.*`, `>`, `_INBOX.>` | all six denied by the NATS server; its own subjects work |
| Delete agent-2, push a new policy after the session lifetime | agent-1 receives it; agent-2 is refused at reconnect ("authorization violation") and keeps its last state |
| Agent-4 with a renewal threshold above its certificate life | exactly one renewal, key rotated, previous key retired after the first proof with the new one, policy updates still arrive |
| Earlier scenarios (drift, notification, conflicts, Core down, RBAC, DB least privilege, graceful stop) | re-verified in the previous run, unchanged |

Findings from these runs, fixed: the real NATS server puts the client certificate in `client_tls.verified_chains`, not in `certs` (found by the first live callout); an agent whose renewal threshold exceeds the certificate life renewed on every cycle (2,198 renewals in a minute) - renewals are now at least an hour apart; `package` failed on hosts with empty apt indexes (now refreshes once and retries); Core and agent ignored SIGTERM as PID 1 (graceful shutdown); issued certificates lacked the Authority Key Identifier, which strict TLS clients (Python 3.13) reject.

Signing-key rotation, run on 2026-10-23 with the same stack (`E2E_SIGNING_KID`, `E2E_PUBLISH_KEYS`, `E2E_RETIRE_KEYS` select the stage; key files in `dev/` must be readable by the Core's user, `chmod 644`): announce `k2` while signing with `k1` -> the agent's `trusted-keys.txt` gains `k2` and `GET /v1/signing/keys` shows both keys known; sign with `k2` -> the next policy applies; retire `k1` -> the agent drops it; retiring the active key stops the Core at startup. See [ROTATION.md](ROTATION.md).

CA rotation and NATS issuer switch, run on 2026-10-23 with the same stack (`E2E_CA`, `E2E_CA_EXTRA`, `E2E_CA_RETIRE`, `E2E_RENEW_BEFORE`, `E2E_LEAF`, `E2E_NATS_CA`, `E2E_ISSUER` select the stage; a second CA and its server certificates were created with `delbert-pki` in another directory and copied next to the first one with a `2` suffix): announce CA2 -> the agent's `ca.pem` holds two certificates and the status shows both trusted; switch to CA2 with `E2E_RENEW_BEFORE=now` -> the agent renewed (new key, issued by CA2), reconnected, applied the next policy; retire CA1 -> bundle back to one certificate, next policy applied; a Core that retires its active CA refuses to start; new NATS issuer (NATS and Core restarted together) -> the agent reconnected in 4 s. See [ROTATION.md](ROTATION.md).

Web UI (milestone M0), run on 2026-10-23: `podman compose -f compose.e2e.yaml up -d --no-build postgres nats core web`, then Playwright (`web/e2e`, image `mcr.microsoft.com/playwright:v1.64.1-noble`) on the compose network. 5 tests pass: redirect to login with strict headers (CSP nonce, `frame-ancestors 'none'`, `nosniff`, `no-store`), wrong then right password then logout with an HttpOnly/SameSite=Strict cookie that is not readable from JavaScript, language and theme switching kept across reloads, a cross-origin POST refused (403), and a user with TOTP signing in through the second-factor step (wrong code refused, next code accepted). Found and fixed while testing: inside a container `request.url` is `0.0.0.0`, so the origin check and redirects now use the `Host`/`X-Forwarded-*` headers (or `WEB_PUBLIC_URL`). Remember that `podman compose up` does not recreate a container for a rebuilt image: `podman rm -f` it first.

Probe: `cargo run -p delbert-agent --example probe -- <identity dir> tls://nats:4222 <other agent>` (copy an agent's `identity/` directory out of its container first).

Not covered: `service` on a real systemd host (unit tests with a fake runner only), Windows, Kubernetes, the `external` signing mode in a deployed flow.

## A branch office behind a proxy (end to end)

`compose.e2e-branch.yaml` adds a site on an **internal** network (no route to the Core or the internet): the site's NATS, `delbert-proxy`, and an agent. Only the proxy is also attached to the Core's network. See [PROXY.md](PROXY.md) for the design.

```sh
podman build --target proxy -t localhost/delbert-proxy .
# Core side up as above, then, as admin: create the proxy ("dns_names": ["proxy", "nats-site"]) and a policy for group "branch"
podman run --rm --network delbert_default -v $PWD/dev/pki/ca.pem:/ca.pem:ro,Z -v $PWD/dev/proxy-identity:/identity:Z \
  --entrypoint delbert-proxy localhost/delbert-proxy enroll --core-url https://core:8080 --ca-file /ca.pem --psk <proxy key> --site branch-a --identity-dir /identity
chmod 644 dev/proxy-identity/key.pem dev/proxy-identity/local-issuer.seed      # development only
export E2E_BRANCH_NATS_ISSUER=$(cat dev/proxy-identity/local-issuer.pub)
E2E_PSK_B1=<agent enrollment key, group branch> podman compose -f compose.e2e-branch.yaml up -d --no-build
```

Scenarios run on 2026-10-23 (all passed):

| Scenario | Result |
|----------|--------|
| Proxy created through the API, enrolled with its one-time key (second use refused) | certificate with the proxy identity and both DNS names; the Core's callout authorizes `proxy:branch-a` |
| Agent in the isolated network enrolls against the proxy's HTTPS, connects to the site's NATS (authorized by the proxy's callout) | assigned to the proxy (`proxy: branch-a`), converges: files, template with a **secret** and an **artifact** fetched through the proxy |
| Reachability from the agent | only `proxy` and `nats-site` resolve; `core`, `nats`, public DNS and the internet do not |
| Policy published at the Core | reaches the agent in about 0.5 s (Core, proxy, site NATS, agent) |
| **Link between proxy and Core cut** | drift still corrected; policy served from the proxy's cache; reports queue (one file per agent); the artifact is served from the proxy's cache to an agent that wiped its own |
| Policy published during the outage, link restored | applied 9 s after the link returns; queue flushed; the Core shows the agent compliant with a fresh report |
| Agent deleted at the Core | the proxy is told, its allow-list drops the agent, the site's NATS refuses its reconnection (`authorization violation`) |

Findings from this run, fixed: the NATS clients took 91 s to notice a dead link (default ping settings) - proxy and agent now ping every 10 s, recovery takes about 9 s; an agent that started before the proxy was ready waited a whole interval - without a policy it now retries after 5 s (a fresh branch converges in 7 s instead of 40 s).

Web UI M4, run on 2026-10-24 with the stack above: 35 Playwright scenarios passed three times in a row (36 now, see below) (live dashboard that follows changes without a reload, form not refreshed under the user, stream refused without a session, axe on 15 screens in two themes plus login in two languages, keyboard skip link, JavaScript budget (about 150 KiB per screen) and same-origin only, five visual baselines, credentials never in the URL, plus all earlier scenarios). Core: `tests/stream.rs` (hints after commit; administrator hears both tenants, a tenant operator only their own) and `tests/overview.rs`. Findings fixed: password in the URL on a pre-hydration login submit; dashboard counts capped at 25 tenants (now one query); my own first budget measurement counted nothing because Next serves chunked, gzip-encoded scripts without `content-length` (now measured with the browser protocol's `encodedDataLength`).

Per-action audit events, run on 2026-10-24 (Core, NATS, one agent; then the branch with the proxy): a policy with a file and a failing service produced `agent.policy.applied`, `agent.resource.changed` and `agent.resource.failed` in the trail, and the next cycles added nothing (the failure is recorded once). **Core stopped**, host drifted: the change waited in the agent's spool (`/var/lib/delbert/events`), and after the restart it was delivered once (spool empty, chain verifies). **Branch, proxy-Core link cut** (`podman network disconnect delbert_default <proxy>`): the event sat in the proxy's `events/` queue while the agent's spool was already empty, and reached the trail after reconnecting.

Not covered: proxy certificate renewal, several proxies sharing agents, a proxy restart under load.

## SSO against Keycloak

`tests/sso.rs` uses a mock OIDC provider. The real thing was checked with Keycloak 26.4 (`start-dev`) next to a Core on the compose network: realm `delbert`, confidential client `delbert` with redirect URI `http://core:8080/v1/auth/sso/keycloak/callback`, a protocol mapper `oidc-group-membership-mapper` (claim `groups`, full path off), group `ops`, user `alice` in it (all with `kcadm.sh`). In Delbert: `POST /v1/sso/providers` with issuer `http://keycloak:8080/realms/delbert` and the mapping `ops → operator@acme` (needs `DELBERT_COOKIE_INSECURE=true` for the plain-HTTP issuer), then a scripted browser: `GET .../login`, follow to the Keycloak form, post the credentials, follow the callback and `POST /v1/auth/sso/exchange`. Remove the containers you started with `podman rm -f`, never `prune`.

## Artifact store against Garage (S3)

The S3 backend is exercised with a single-node Garage (v2.1.0) on the compose network. Throwaway setup; remove only what you created (`podman rm -f`, `podman volume rm`, never `prune`):

```sh
podman volume create delbert_garage_test
podman run -d --name delbert_garage_test --network delbert_default \
  -v ./garage.toml:/etc/garage.toml:Z -v delbert_garage_test:/var/lib/garage:Z docker.io/dxflrs/garage:v2.1.0
G="podman exec delbert_garage_test /garage"
$G status                                   # note the node id
$G layout assign -z dc1 -c 1G <node id> && $G layout apply --version 1
$G bucket create delbert-artifacts
$G key create delbert                       # prints the key id and secret
$G bucket allow --read --write --owner delbert-artifacts --key delbert
```

`garage.toml`: `db_engine = "sqlite"`, `replication_factor = 1`, `rpc_secret` (64 hex), `[s3_api] s3_region = "garage"`, `api_bind_addr = "[::]:3900"`. Then run `cargo test -p delbert-core --test blobs` with `S3_TEST_ENDPOINT=http://delbert_garage_test:3900`, `S3_TEST_BUCKET`, `S3_TEST_ACCESS_KEY` and `S3_TEST_SECRET_KEY`. In production the Core uses `DELBERT_ARTIFACT_STORE=s3` with the same settings (`DELBERT_S3_*`).

Shared artifacts and variables, run on 2026-10-24: Core `tests/globals.rs` (shared artifact inherited, overridden by the tenant, downloaded by hash by the agent, moves every agent's version; layers global < tenant < group < agent, constants refused below and enforced over policy defaults, masked render preview, tenant administrator limited to tenant layers, audit keeps only value hashes), unit tests for the folding rules in `variables.rs`; Playwright `shared.spec.ts` (36 scenarios pass, axe also on `/shared`). Live in the Podman stack (3 agents, one behind the proxy): a shared template with a constant `region`, a shared `env`, a tenant `port` that beats the policy default and an agent-level `env=canary`; each host received its own rendering, with its hostname and the sealed secret, within one cycle.

## Operator on K3s

Run by hand on 2026-11-01 (Podman 5 rootless for the Core stack, rootful Podman for K3s). Not automated yet ([ROADMAP.md](ROADMAP.md)).

1. K3s at the minimum supported version, in a privileged container: `sudo podman run -d --name delbert-k3s-test --privileged -p 127.0.0.1:6443:6443 --tmpfs /run --tmpfs /var/run docker.io/rancher/k3s:v1.31.14-k3s1 server --disable traefik --disable servicelb --disable metrics-server --tls-san 127.0.0.1`; copy `/etc/rancher/k3s/k3s.yaml` out for `kubectl` (never touch the user's own kubeconfig).
2. Images: `podman build --target core -t localhost/delbert-core .` and `--target operator -t localhost/delbert-operator .`; load the Operator into K3s with `podman save localhost/delbert-operator | sudo podman exec -i delbert-k3s-test ctr images import -`.
3. Core stack from [quickstart.md](quickstart.md) (`dev/pki` already created) under its own project: `podman compose -p delbert-k8s -f compose.e2e.yaml up -d --no-build postgres nats core`.
4. In the Core: tenant `acme`; variables `LOG_LEVEL` (tenant) and `LOG_LEVEL`, `PORT` (group `prod`); secret `db`; artifact `app.toml`; a single-use enrollment key; then `PUT /v1/tenants/acme/deliveries/prod` with `{"agent":"operator-k3s","secrets":["db"],"files":["app.toml"]}`.
5. In the cluster: `kubectl apply -k deploy/kubernetes/operator`, ConfigMap `delbert-ca`, Secret `delbert-operator-enroll`; the Core is on the host, so `DELBERT_CORE_URL=https://core:8080` plus `hostAliases` (`core` → the Podman bridge gateway, `10.88.0.1`). Namespace `shop` with the RoleBinding to `delbert-operator-delivery`, a `Deployment` using `envFrom` and a volume, and a `DelbertBinding` (`tenant: acme`, `environment: prod`, `restartWorkloads`).
6. Checked (resync set to 10 s with `DELBERT_RESYNC_SECS`): the scenarios listed in [OPERATOR.md](OPERATOR.md) "Verified on a real cluster".
7. Clean-up, only what was created: `podman compose -p delbert-k8s -f compose.e2e.yaml down -v` and `sudo podman rm -f delbert-k3s-test`.

## Installers

What was run, and how to repeat it ([install.md](install.md) has the summary table).

- **Static binaries:** `cargo zigbuild --release --target x86_64-unknown-linux-musl --workspace` (cargo-zigbuild 0.x with zig 0.17 from PyPI): every binary links statically.
- **Container install:** thin images from those binaries (`FROM debian:13-slim`, the binary copied in; tags `localhost/delbert-core:test` and `localhost/delbert-tools:test`), then `deploy/container/install.sh --host delbert.example.com --registry localhost --version test --no-web --no-pull` with Docker 29. Seen: the one-shot container wrote the keys, NATS came up with the callout, the Core logged `nats: core authorized` and answered `/healthz` through the published port with the generated CA; a second run of the script changed nothing. With `DELBERT_MFA_REQUIRED=none` for the test: tenant, policy and enrollment key created through the API; `delbert-agent run` in a `debian:13-slim` container reached the Core and NATS by the published name (`--add-host delbert.example.com:host-gateway`), enrolled, applied the policy (`compliant: true` in `GET .../agents`). The policy carried a `C:/...` resource guarded by `when: facts.os_family == 'windows'`: accepted by the Core, not applicable on the Linux agent.
- **Packages:** nfpm was not available where this was developed, so the package *content* was laid down by hand in `debian:13-slim` and `fedora:latest` containers (binaries, units, configuration files, the maintainer scripts run in order) and the checks of `packaging/test-packages.sh` passed on both: service accounts, modes, `delbert-core --check-config` on the packaged `core.toml` after `delbert-pki bootstrap`, agent `apply`/`check`. The real `.deb`/`.rpm` are built and installed by the `packaging` CI job.
- **Windows:** `cargo zigbuild --target x86_64-pc-windows-gnu -p delbert-agent -p delbert-proxy -p delbert-pki -p delbert-wire --tests --bins` compiles and links. Nothing was executed on Windows; `packaging/windows/smoke-test.ps1` and the MSI install run in the `windows` CI job.
- **Helm chart:** not rendered locally; `helm lint` and two `helm template` variants run in the `packaging` CI job.

## The account, cron, sysctl and block verbs on a real root

Unit tests use a fake command runner and a sandbox root. To see the real tools, run the static agent as root in a throw-away `debian:13-slim` container (`mkdir /etc/cron.d` first: the image has no cron) with a policy that declares a group, a user in it (uid, supplementary group, shell, home, `create_home`), `user: { name: games, state: absent }`, a `cron` job, a `block_in_file` and a `line_in_file` with `state: absent`:

```sh
delbert-agent check policy.yaml                                              # drift, exit 2
delbert-agent apply policy.yaml --allow-local-policy --cron-allow /usr/local/bin/backup.sh   # everything "changed", exit 0 (the opt-in for an unsigned file was added later)
DELBERT_CRON_ALLOW=/usr/local/bin/backup.sh delbert-agent check policy.yaml  # everything "ok", exit 0
```

Seen on 2026-11-10: `deploy:x:1800:1800:Deploy user:/home/deploy:/bin/bash`, `groups=1800(deploy),33(www-data)`, the home created, `games` gone, `/etc/cron.d/backup` 0644 root with `30 2 * * 1-5 deploy /usr/local/bin/backup.sh --to '/srv/backup dir' 100\%`, both `debug` lines removed and the block appended. `sysctl` was exercised only against a sandbox tree (`/proc/sys` is read-only in an unprivileged container), and no cron daemon read the file.

## `get_url`, `mount` and `command` for real

- **`get_url`:** on the development host with a sandbox root (`delbert-agent apply get.yaml --root /tmp/r`): a file fetched over HTTPS from `raw.githubusercontent.com` with its real hash was written (identical to the local copy); the same URL with a wrong hash failed with "nothing was written" and left no file.
- **`mount` and `command`:** the static agent as root in `docker run --privileged debian:13-slim`, policy: a directory, a `tmpfs` mounted on it (`opts: "size=8m,noexec"`), a command `touch` with `creates` as `user: nobody`, and a `sleep 30` with `timeout_seconds: 2`. Seen on 2026-11-10: without `DELBERT_COMMAND_ALLOW` the commands fail with the allow-list message; with it, `/proc/mounts` shows `tmpfs /srv/scratch tmpfs rw,noexec,relatime,size=8192k`, `/etc/fstab` has the line, the marker file belongs to uid 65534, the slow command is reported as `timed out after 2s and was killed`; a second check finds mount and marker compliant. Not run: NFS or block devices, `remount` on a real mount, a busy unmount.

## The `certificate` verb against Pebble

`crates/delbert-agent/tests/acme_pebble.rs` runs the verb against Pebble, Let's Encrypt's test CA, with `pebble-challtestsrv` as DNS server (every name resolves to 127.0.0.1). It is skipped unless the binaries are given; ghcr.io (Pebble's image) may be blocked, so build them from source:

```sh
GOBIN=$PWD/bin go install github.com/letsencrypt/pebble/v2/cmd/{pebble,pebble-challtestsrv}@v2.10.3
PEBBLE_BIN=$PWD/bin/pebble PEBBLE_CHALLTESTSRV_BIN=$PWD/bin/pebble-challtestsrv \
  PEBBLE_DIR=$(go env GOMODCACHE)/github.com/letsencrypt/pebble/v2@v2.10.3 cargo test -p delbert-agent --test acme_pebble
```

DNS-01 runs in two more tests of the same file: through acme-dns (a minimal acme-dns in the test sets the TXT in `pebble-challtestsrv`, which serves the CNAME from the challenge name), and through RFC 2136 against BIND when `DELBERT_TEST_BIND_IMAGE` names an image (Docker needed):

```sh
DELBERT_TEST_BIND_IMAGE=internetsystemsconsortium/bind9:9.20 PEBBLE_BIN=... cargo test -p delbert-agent --test acme_pebble
```

Seen on 2026-12-07 (Pebble 2.10.3, BIND 9.20): a certificate for `*.example.com` and `example.com` through a TSIG-signed update (both values at `_acme-challenge.example.com`, removed afterwards: `dig` finds nothing); a wrong TSIG key refused by BIND; an order through acme-dns following the CNAME; wrong acme-dns credentials refused. HTTP-01: an order answered by the agent on the HTTP-01 port (two names, key 0600, leaf and chain, account kept, inventory entry with source `certificate`); a second run compliant with the same serial and no request; a reissue for other names through a webroot served by a plain HTTP server, tokens removed afterwards; a name outside `allowed_domains` refused before any request; a refused order (nobody answers on the port) failed, and the next run waited without contacting the CA. Not run: Let's Encrypt staging, EAB against a commercial CA.

Central issuance (the Core orders into a `tls` secret) runs against the same Pebble in `crates/delbert-core/tests/tls_central.rs` (with `DATABASE_URL`; skipped without the `PEBBLE_*` variables), through acme-dns: an order at once after `PUT .../acme`, nothing due afterwards, a renewal on demand with the same account, a failure that backs off and is audited, the conflicts (import over a renewed secret, deleting its issuer). The import test of the same file needs no Pebble: PEM with a PKCS#1 RSA key and the CA first, PKCS#12 with AES and with legacy 3DES/RC2 (fixtures made with OpenSSL 3.0 in `tests/fixtures`, valid for 100 years), a wrong password.

## Backup and restore drill

Run on 2026-11-15 with Docker 29 on the container install (thin images from the static binaries, no web UI), following [install.md](install.md) "Backup and restore" to the letter.

1. State: a tenant, a template artifact, a policy that uses it, an agent enrolled and compliant; 11 audit events, `GET /v1/audit/verify` clean.
2. Backup with the three documented commands (`pg_dump -Fc`, the keys volume, the Core volume) plus `.env`.
3. Disaster: `compose down -v` (every volume removed). The agent container kept running with its identity.
4. Restore with the commands now in install.md (keys and Core data into fresh volumes first, `pg_restore --no-owner` into the database the init script prepared, `./install.sh`).
5. Seen: `{"events":12,"first_bad":null}` (the new login is the twelfth), the same CA, the policy listed, the agent reconnected by itself and reported compliant; the runtime role still has SELECT and INSERT but neither UPDATE nor DELETE on `audit_events`; after deleting the agent's artifact cache and the rendered file, the file came back (the artifact was downloaded from the restored store).

What the drill changed: the restore steps did not say that the keys must be back **before** the first start (an empty keys volume makes the one-shot service create a new CA); the order and the exact commands are now documented. Not covered: Kubernetes and package installs, S3 artifacts, content directories with data, a restore on a different host name.

## The agent on a real systemd

Run on 2026-11-15: systemd 257 as PID 1 in a privileged `debian:13-slim` container (`--privileged --cgroupns=host`, `/lib/systemd/systemd` as the command), joined to the network of the container install. It is a real systemd, not a virtual machine: no kernel of its own, no boot. The agent package was a `.deb` built with `dpkg-deb` from the same files, modes and maintainer scripts as `packaging/nfpm/agent.yaml` (nfpm builds the published one in CI). A test unit `demo.service` runs a script that exits 1 when `/etc/demo.conf` says `mode=bad`.

| Step | Seen |
|------|------|
| `install-agent.sh --package ... --core-url ... --psk ...` | package installed, unit enabled and started, agent enrolled; the key removed from `/etc/delbert/agent.env` (0600 root); `/var/lib/delbert` 0700 |
| Policy v1: `copy` of the configuration, `service: { name: demo, state: started, enabled: true }`, a restart handler with `remediation` | `demo` active and enabled, agent compliant |
| `systemctl disable --now demo` by hand | started and enabled again at the next cycle |
| `dpkg -i` of a newer package | service restarted by the upgrade, `agent.env` kept |
| Policy v4 with `mode=bad`, `on_failure: rollback` | `demo stopped being active 1 s after it came up` → `RolledBack: demo: already stopped; re-applied the last known good policy v3 (3 resources changed); demo: started and verified`; configuration back to `mode=good`; the Core shows `remediation.state: rolled_back`, `failed_version: 4`, `running_version: 3`, `compliant: false`; audit event `agent.policy.rolled_back`; the quarantine held in the following cycles |
| `dpkg -r delbert-agent` | service stopped and disabled; identity and `agent.env` kept |

**What the run found.** The first attempt ended with `rollback requested but there is no last known good policy`: the agent read the issue time of the stored policy with the standard base64 alphabet, while a token is base64url without padding, so the last known good policy was never usable and a rollback could not happen on any host. Fixed (`delbert_wire::jws::token_issued_at`, with a test on real signed tokens). The unit tests had only exercised the remediation with a policy handed to it.

Also seen, and left as it is: a `Type=simple` service that dies right after `systemctl start` is reported as started by systemd, so a `service: started` resource without `remediation.verify` shows "changed" at every cycle instead of a failure. Not run: `kill: after_timeout` on a service that will not stop, `stop` without rollback (an RPM host and a forced release: next section).

## The agent on an RPM host

Run on 2026-12-07, in the same way as the Debian run above: systemd 257 as PID 1 in a privileged `almalinux/10-init` container (glibc 2.39), joined to the network of a compose stack (`compose.e2e.yaml`: PostgreSQL, NATS, Core). Fedora was the first choice, but its package mirrors were not reachable from the test environment; AlmaLinux 10 is the same RPM family. The package was a real `.rpm` built by nfpm 2.43 from `packaging/nfpm/agent.yaml` (the release binary, two versions for the upgrade). `demo.service` as in the Debian run: it exits 1 unless `/etc/demo.conf` says `mode=good`.

| Step | Seen |
|------|------|
| `install-agent.sh --package delbert-agent-*.rpm --core-url ... --psk ...` | first attempt failed: `hostname: command not found` (minimal RHEL/AlmaLinux/Fedora images lack the `hostname` package); fixed with `uname -n`. Then: package installed, unit enabled and started, agent enrolled; key removed from `/etc/delbert/agent.env` (0600 root); `/var/lib/delbert` 0700 |
| Policy v1: `package: procps-ng present`, `copy` of the configuration, `service: { name: demo, state: started, enabled: true }`, a restart handler with `remediation` | 4 resources, `demo` active and enabled, agent compliant; `package` works through `dnf`/`rpm` |
| `systemctl disable --now demo` by hand | started and enabled again at the next cycle |
| `rpm -U` of the newer package | service restarted by the upgrade (new PID), `agent.env` kept as it was (no `.rpmnew`) |
| Policy v2 with `mode=bad`, `on_failure: rollback` | `RolledBack: demo: already stopped; re-applied the last known good policy v1 (3 resources changed); demo: started and verified`; configuration back to `mode=good`; the Core shows `remediation.state: rolled_back`, `failed_version: 2`, `running_version: 1`, `reason: demo stopped being active 1 s after it came up`; audit event `agent.policy.rolled_back` |
| Manual fix on the host (the script accepts `mode=bad`), then `POST .../agents/alma-1/remediation/force {version: 2, note}` | `204`; audit `remediation.force`; the agent at the next notification: `the Core released v2: applying it again`, `applied policy v2 (4 resources, compliant: true)`; the Core shows `remediation: null`, `force_pending: false` |
| `rpm -e delbert-agent` | service stopped and disabled, binary removed; identity, policies and state in `/var/lib/delbert` kept. `agent.env` is kept as `agent.env.rpmsave` (rpm renames a changed `config|noreplace` file on removal, where dpkg leaves it in place): rename it back before a reinstall |

Not run: `kill: after_timeout`, `on_failure: stop`, SELinux in enforcing mode (a container has none of its own).

## The chart on K3s

`deploy/helm/test-on-k3s.sh <registry> <tag> <delbert-pki> <delbert-agent>` against any cluster that `kubectl` and `helm` point at; the `kubernetes` CI job runs it on a single-node K3s v1.31.14 installed on the runner (first green run: 2026-11-15, CI run 19). It creates the keys and the `delbert-pki` Secret, runs `helm install --wait` (Core as a thin image from the static binary, the real web image, the bundled PostgreSQL and NATS), reaches `/healthz` through the LoadBalancer Service with the generated CA, logs in with the generated admin password, creates a tenant, a policy and an enrollment key, starts an agent **outside** the cluster (the runner itself, sandbox root) and waits for it to report compliant; then `helm upgrade` with changed values and checks that the generated passwords did not change, the audit chain verifies and the agent finds the restarted Core by itself.

It could not be run where this was developed: K3s starts in a privileged container there, but its pods do not (`runc create failed` in the nested sandbox). Not covered: an external database, the ingress of the web UI, more than one node, a K3s newer than 1.31.

## What CI proved on its first runs (2026-11-10 to 2026-11-15)

The jobs added with the installers went to `main` without anybody seeing a run. What happened when they ran:

| Job | First result | What had to change |
|-----|--------------|--------------------|
| `windows` | green at the first run | nothing: unit tests, smoke test, MSI install and removal on Windows Server 2022 |
| `packaging`: packages | failed | nfpm does not expand variables in `contents.src` (the script fills the placeholders); Fedora's rpm refuses unsigned packages (`--nosignature` until they are signed) |
| `packaging`: Helm | green once reached | nothing: `helm lint` and both `helm template` variants |
| `packaging`: container installer | failed | the runner has Podman installed and Docker running: the installer now picks an engine whose compose really answers, and has `--engine` |
| `kubernetes` | green at the first run | nothing |

## Enrollment with the CA fingerprint

Run on 2026-11-15 against the container install (Docker): `delbert-pki --dir /keys fingerprint` in the keys volume printed the SHA-256; `GET /v1/ca` answered without credentials; in a `debian:13-slim` container that never had `ca.pem`, `delbert-agent enroll --core-url ... --psk ... --ca-sha256 <64 times a>` ended with `the server's CA certificate does not have the pinned fingerprint: refusing` and `--ca-sha256 <the fingerprint>` with `enrolled as acme/pin-01`; the agent was then listed by the Core. Not run: through a proxy, during a CA rotation (two certificates in the bundle), from the MSI.
