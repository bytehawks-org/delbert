# Delbert - Changelog

## 2026-12-24

- **Dependencies with known vulnerabilities updated:** `serde_json` 1.0.157, `url` 2.5.9, `kube` 4.2.1, `rustix`, `serde`, `utoipa` 6 with `utoipa-swagger-ui` 10 (`zip` 9; its exceptions left `.cargo/audit.toml`); `next` 16.5.3, `monaco-editor` 0.58.0, `semver`. 267 Rust tests pass; the OpenAPI document keeps the same paths, schemas and status codes; the web e2e tests give the same results as before the update. What is left: [REVIEW.md](REVIEW.md) 2.
- **Major updates:** `ed25519-dalek` 3, `nkeys` 0.6, `age` 0.13, `sqlx` 0.9 (Rust 1.94 or later to build), `async-nats` 0.53 with only the features in use. No format changed. Upgrade run in the lab on the same data: Core and proxy first with the old agents still running (a rotated secret arrived), then the agents.
- **Fixed: first start on your own PostgreSQL.** Migration 5 creates `delbert_app` only when it is missing, so the schema owner needs no `CREATEROLE`. Databases that ran the old text are taken over at start; going back to an older Core afterwards would need the old checksum.
- **Fixed: `create_home: true` and files under `/home`** with the packaged agent: `ProtectHome` is gone from its unit.
- **CI:** `npm audit` with reviewed exceptions (`npm run audit`); the lab runs on every push, twice. **Release:** the web UI archive and its unit are published (`packaging/build-web.sh`).
- **Lab:** upgrading the web UI restarts it before it is checked.
- **The lab** ([LAB.md](LAB.md), `deploy/lab/`): an Ansible playbook that installs Core, proxy and two agents (nginx, MySQL) from the packages, on systemd containers or on real machines, and verifies them.
- **Step-by-step guides:** [INSTALL-CONTAINERS.md](INSTALL-CONTAINERS.md) and [INSTALL-LINUX.md](INSTALL-LINUX.md); [install.md](install.md) stays the reference.
- **Project review** ([REVIEW.md](REVIEW.md)): ten findings, among them vulnerable dependencies and a first start that failed on your own PostgreSQL.
- **Web UI without containers:** `delbert-web.service`, `web.env.example` and an archive built by `deploy/lab/build.sh`.
- **Site NATS follows the proxy's certificate:** `site-nats-certs.sh` and a drop-in for `delbert-proxy.service`.
- **Packaged examples** use DNS names (certificates hold no IP address) and a separate certificate directory for NATS.
- **Renewal of the Core's and NATS's certificates** documented ([ROTATION.md](ROTATION.md)).

## 2026-11-15

### Phase 0 of the plan: proving what exists
- **Fixed: a rollback could never start.** The agent read the issue time of its last known good policy with the standard base64 alphabet (a token is base64url without padding), so the policy was "not there" and `on_failure: rollback` was always skipped. Found by the first run on a real systemd; `delbert_wire::jws::token_issued_at` with a test on signed tokens.
- **CI:** the `windows` job passed at its first run (unit tests, smoke test, MSI installed and removed on Windows Server 2022). The `packaging` job failed because nfpm does not expand variables in `contents.src`: the build script now fills the placeholders itself.
- **Backup and restore drill** on the container install: passed; the restore steps in [install.md](install.md) are now exact commands (keys before the first start).
- **Agent on a real systemd 257:** `install-agent.sh`, `service`, drift repair, package upgrade and removal, remediation with rollback ([TESTING.md](TESTING.md)).
- **Chart on K3s:** new `kubernetes` CI job (`deploy/helm/test-on-k3s.sh`): install, API through the LoadBalancer Service, an agent enrolled from outside the cluster, upgrade. Green at its first run, with the whole workflow (11 jobs).
- **Container installer:** picks an engine whose compose really answers; `--engine`.
- **Phase 1:** an unsigned policy file reaches the real system only with the local opt-in `DELBERT_ALLOW_LOCAL_POLICY` (exit 3 otherwise; a sandbox `--root` and `check` are unaffected); a timed-out `command` takes its whole process group with it; a cron job, a download and a sysctl boot file are removed when they leave the policy.
- **Enrollment with a fingerprint:** `--ca-sha256` instead of a copy of `ca.pem` (agent, `install-agent.sh`, `install-agent.ps1`, MSI property `CA_SHA256`); public `GET /v1/ca` on the Core and on the proxy; `delbert-pki fingerprint`. Only the certificate with the pinned SHA-256 is kept.
- **Test:** `mfa_totp_recovery_and_reset` failed once in CI (run 21) because it asked twice for "the code of now" and a 30-second step ended in between (12:00:29 and 12:00:30 in the log); it now replays the exact code of the confirmation.
- **Paging:** `GET /v1/tenants/{t}/agents` takes `limit` and `after`, answers `X-Next-After` when more exist and is capped at 10000 without parameters; the body is still an array.
- **Signed packages:** deb and rpm are signed in CI and in releases, with the repository secret `PACKAGE_SIGNING_KEY` or, without it, with a staging key made for the run; the public key is published as `delbert-signing-key.asc`; `install-agent.sh` imports it and lets rpm verify. `packaging/generate-signing-key.sh` creates a key ([install.md](install.md) "Signing the packages"). The release builds both architectures in one job so that they share the key.
- **`command` in the audit trail:** exit code and the first 200 characters of the output and error output, with every value of the policy's secrets replaced by `***` before cutting, logging or sending.
- **Undefined variables:** saving a policy, and the editor's dry run, return `warnings` for every `vars.x` read by a template or a `when` that a targeted agent would not have (policy defaults, the template's own `vars` and the shared, tenant, group and agent layers count as defined), for a template artifact that does not exist yet, and for a template that does not parse. Advisory: the save succeeds. The console lists them under the editor (EN/IT).
- [PLAN.md](PLAN.md): the order in which the open items get done.

## 2026-11-14

### Command aliases: `delbert` / `dg` and `overlook`
- **Name stays Delbert** (a rename to Butler, Majordima or Housegauge was weighed and dropped: [STATUS.md](STATUS.md) decisions).
- **One executable, three names** ([POLICY.md](POLICY.md) "The command line"): `delbert` and `dg` take the commands that change (`apply`, `apply-signed`, `enroll`, `run`, `service`), `overlook` the ones that only look (`validate`, `schema`, `check`, `check-signed`), `delbert-agent` all of them. A command of the other family is refused with a pointer, exit code 64. Services, container entrypoints and scripts are unchanged.
- **Where the aliases come from:** symlinks in the deb/rpm packages, the agent image and the `.tar.gz`; copies in the MSI and zip, with the install folder on `PATH`. On Windows the service always runs `delbert-agent.exe`.
- Tests: 3 unit and 3 integration tests (through real symlinks); the packages' content checked in Debian and Fedora containers with the aliases; the Windows smoke test and the MSI check cover the aliases but have not been run.

## 2026-11-10

### `get_url`, `mount`, `command`
- **`get_url`:** download with a mandatory SHA-256; nothing is requested when the destination already has the hash, nothing is written when the download does not match; http(s) only, no credentials in the URL, 256 MiB.
- **`mount`:** one `/etc/fstab` line edited in place plus `mount`/`umount`/`remount`; states `mounted`, `present`, `unmounted`, `absent`; `/` refused; a busy filesystem leaves fstab untouched.
- **`command`:** the design of ABSTRACT §3, enforced by the agent: local allow-list `DELBERT_COMMAND_ALLOW` (`path` or `path@sha256`, guards included; empty = every command refused), argv without a shell, mandatory guard (`creates`/`onlyif`/`unless`) and timeout, declared user, closed environment, must converge (handlers excepted). Runner: `exec` with user switch, deadline and bounded output capture.
- Tests: 14 new agent tests (a local HTTP server for downloads, real processes for the timeout and the environment), validation tests; run for real: an HTTPS download through the system trust store, a tmpfs mount and commands as `nobody` in a privileged Debian container ([TESTING.md](TESTING.md)).
- **MVP assessment** in [STATUS.md](STATUS.md).

### More verbs: `block_in_file`, `user`, `group`, `cron`, `sysctl`
- **Policy:** five new verbs, validated at save and again on the agent ([POLICY.md](POLICY.md): "Lines and blocks", "Users and groups", "Kernel parameters", "Scheduled jobs"). Conflict keys: user name, group name, cron job name, sysctl key, path + marker. `root`, uid 0 and gid 0 cannot be managed. Removing a configuration line was already there: `line_in_file` with `state: absent` (now documented with examples).
- **Agent:** `block_in_file` (marked block, replaced in place, removed with its markers); `group`/`user` through the shadow tools, state read from the local files, no password, additive memberships; `sysctl` read and written in `/proc/sys` plus `/etc/sysctl.d/90-delbert-<key>.conf`; `cron` as one file in `/etc/cron.d` with the command quoted from an argv.
- **`cron` is off by default:** the executable must be on the agent's local allow-list (`DELBERT_CRON_ALLOW` / `--cron-allow`, also on `check`/`apply`), a closed list of variables, foreign files never touched.
- **Compatibility:** an agent older than this release rejects a policy that uses the new verbs (unknown field): upgrade the agents first. None of the new verbs works on Windows (`block_in_file` does).
- Tests: 12 agent unit tests, 3 validation tests; the whole set run on a real Debian 13 root with the real `useradd`/`groupadd`/`userdel` ([TESTING.md](TESTING.md)).

### Installers for containers, Kubernetes and packages; Windows agent (preview)
- **Keys in one step:** `delbert-pki bootstrap --core-dns ... --nats-dns ...` creates the CA, the certificates of the Core and NATS, the Core's NATS client certificate, the secrets key, the NATS issuer and the signing key `k1`; existing files are kept.
- **Containers** (`deploy/container`): `compose.yaml` for Podman or Docker with a one-shot service that creates the keys in a volume, PostgreSQL with the runtime role, NATS with the callout, Core and web UI; `install.sh --host <name>` writes `.env` with random passwords and starts it. The `tools` image owns `/keys` as uid 10001. Run for real (Core healthy, a static agent enrolled and applied a policy).
- **Kubernetes** (`deploy/helm/delbert`): chart with Core, NATS, web UI (optional ingress), optional single PostgreSQL, passwords generated once and kept, NetworkPolicy for the database; keys from a Secret made from the `bootstrap` directory. Not rendered or installed during development (CI lints it).
- **Linux packages** (`packaging/`): static musl binaries (cargo-zigbuild), `.deb`/`.rpm` with nfpm for `delbert-agent`, `delbert-core`, `delbert-proxy`, `delbert-tools`; systemd units for the Core and the proxy (hardened, own service accounts), packaged `core.toml` / `core.env` / `proxy.env`; `install-agent.sh` (download, checksum, install, enroll, start, remove the key from the file). The agent unit now starts `/usr/bin/delbert-agent`.
- **Windows agent, preview** ([WINDOWS.md](WINDOWS.md)): the agent, the proxy and the tools build for Windows. Policy paths may have a drive (`C:/...`): accepted by validation, refused on a non-Windows agent, mapped to `<root>/C/...` in a sandbox root. `owner`/`group`/`mode` are refused on Windows. `service` uses the Service Control Manager; facts come from the registry; `delbert-agent service install | uninstall | run` (Windows Service, LocalSystem, restart on failure, log file); private directories get a SYSTEM/Administrators ACL. MSI (WiX 5) and `install-agent.ps1`. Compiled only: not yet run on Windows.
- **`delbert-fs`:** portable `replace_file`; new `create_private_dir`. `delbert-sign keygen` now writes the private key crash-safely with its final mode (it was created with the default mode and restricted afterwards).
- **CI and releases:** `windows` and `packaging` jobs; `release.yml` publishes images (cosign, SBOM, provenance), the chart, packages, MSI, scripts and `SHA256SUMS` on a tag `vX.Y.Z`.
- **Docs:** [install.md](install.md) rewritten around the three install paths, with a table of what was verified and how.

## 2026-11-01

### Documentation alignment
- README, `install.md`, `quickstart.md`, `SCOPE.md`, `FRONTEND.md` and `CONTENT.md` no longer describe the web UI, the Operator, OpenAPI, certificate renewal and the content API as missing or planned: they match [STATUS.md](STATUS.md).

### Repository layout and the online editor
- **Layout** ([REPOSITORY.md](REPOSITORY.md)): `policies/`, `files/`, `templates/`, `variables/` with `tenant/`, `groups/<g>/` and `hosts/<h>/` inside the tenant's tree; one repository per tenant (tree at the root) or several tenants (`tenants/<t>/`). The folder sets the policy target; a contradicting `target` rejects the snapshot. New `target.agents`. Variables come from the repository (`variables/*.yaml`: `vars`, `locked`), are owned by the source like policies, and `prune` deletes the ones that left it (migration `0024`). The old flat layout still works. README.md, `.gitkeep` and `*.example` are ignored. Files and templates per group/host are refused (not supported yet).
- **Template repository** in `deploy/repository-template/` (validated by a test).
- **Editor** (Core): sources can be `writable` (migration `0025`), permission `content:edit` (tenant-admin, operator); `GET .../files`, `GET .../file`, `POST .../validate` (the problems a change would introduce, with the sync's parser) and `POST .../commits` (git: a new branch `delbert/<user>-<time>`, the tracked branch is never written; directory: in place). Audited as `content.commit`.
- **Editor** (console): `/content/{source}/edit` with Monaco served from the console itself, validation as you type, commit to a new branch; allow-list of the pass-through extended; CSP: nonce for Monaco's styles, `style-src-attr` and `font-src data:` (measured). Tests: `tests/repository.rs` (6), `e2e/repo-editor.spec.ts` (Chromium against a real Core, axe clean, no CSP violation).


### Containers: the `container` verb
- **Policy:** `container` (name, image, state running/stopped/absent, ports, volumes, `env`, `env_from`, `secret_from`, restart, command, engine); validated at save, nothing privileged can be declared, secrets mounted must be listed in `spec.secrets`.
- **Agent** (`containers.rs`): Podman or Docker through an argv; configuration hash in a label (HMAC keyed from the agent identity) and recreation on change; variables from the layered `vars`, secrets as read-only files under `/run/delbert/secrets` (never in argv or `inspect`); foreign containers refused; `Ctx.secrets_dir`.
- Tests: unit tests with a scripted engine; `tests/containers.rs` against a real Podman 5.7 (ignored by default, [TESTING.md](TESTING.md)). Docker not run.

### Remediation and rollback to the last known good
- **Policy:** `remediation` on service resources (`verify`, `on_failure` none/stop/rollback, `stop` with an optional forced kill, `start`); validated at save.
- **Agent** (`remediation.rs`): verification after a change, clean stop with deadline (SIGKILL only if declared), atomic whole-policy rollback to the last known good (`policy.lkg.jws`, verified as of its issue time), quarantine of the failed version, orphans removed only after verification. New events: `policy.rolled_back`, `remediation.failed|stopped|skipped`, `service.stop_forced`.
- **Core** (migration `0023`, `remediation.rs`): the agent is *inconsistent* (`remediation` in `GET .../agents`, `inconsistent` in the overview); `POST/DELETE .../remediation/force` with the new permission `agents:remediate` (tenant-admin) signs a one-time release into the effective policy (`force`), audited with the note. Tests: `tests/remediation.rs`, unit tests with a scripted `systemctl`. Not run on a real systemd host. See [REMEDIATION.md](REMEDIATION.md).

### Orphaned files
- A new policy version that no longer declares a file, link or empty directory makes the agent remove it (`orphans.rs`, `state.json` → `managed`), after a clean cycle and only for what the agent applied itself; `keep_if_absent_in_policy: true` on the old resource keeps it. Removals are report entries and `agent.resource.changed` events. Design of the remediation (LKG rollback, quarantine, forced release) in [REMEDIATION.md](REMEDIATION.md); not implemented yet.

### Host facts and per-resource `when`
- **Agent** (`facts.rs`): read-only collectors (OS family, distribution, version, kernel, hostname, domain, addresses without loopback/link-local/container interfaces; `if-addrs` 0.15) plus local facts (machine id, custom documents of `DELBERT_FACTS_DIR`). The shared subset rides on the compliance report when it changes and at least every `DELBERT_FACTS_INTERVAL_SECS` (900); nothing else leaves the host.
- **Core** (migration `0022`, `facts.rs`): the subset (known keys only, bounded, addresses parsed) is stored next to the latest report, overwritten, not audited, deleted with the agent; returned by `GET .../agents` as `facts` / `facts_at`; `GET .../render` uses it.
- **`when` per resource**, evaluated on the agent (MiniJinja expression over `facts` and `vars`): false = `not_applicable` (also for dependents), unevaluable = failed. Validated at save. Two resources with different `when` on the same thing are accepted and kept by the Core ("both kept"); the agent fails both if both hold on one host. `target.when` stays refused.
- Tests: `tests/facts.rs` (NATS), engine, compile and facts unit tests. See [POLICY.md](POLICY.md) "Facts".

### Audit of delivered configuration
- The Operator reports `delivery.applied` (once per change of content, with version and restarted workloads) and `delivery.failed` (once per distinct error) to the Core, which appends them to the hash-chained trail as `agent.delivery.applied` / `agent.delivery.failed`. New endpoint `POST /v1/agent/{t}/{agent}/events` (the HTTP twin of the bus batch, same proof and ingestion). Test: `tests/deliveries.rs`. See [OPERATOR.md](OPERATOR.md), [API.md](API.md).

### Container configuration delivery: design and Operator skeleton
- Component documentation: [OPERATOR.md](OPERATOR.md).
- **Design** ([ABSTRACT.md](ABSTRACT.md) §5): containers are ephemeral, so workloads get no agent and no identity; configuration is delivered per namespace/environment and audited at that level, not per pod. Kubernetes: the Operator materializes a `ConfigMap` and a `Secret` from a `DelbertBinding`; Podman/Docker: the host agent resolves `env_from`/`secret_from` of the `container` resource. Rejected for now: sidecar agent with a reusable environment PSK, per-pod identity, workload auth with projected ServiceAccount tokens.
- **New crate `delbert-operator`** (kube 4.2, k8s-openapi 0.28 with `v1_34`): the `DelbertBinding` CRD (`delbert.bytehawks.io/v1alpha1`, namespaced; tenant, environment, object names, workloads to restart; status with observed version and content hash) and `render`, a pure function from a resolved bundle to `ConfigMap` + `Secret`. Sensitive values never reach the `ConfigMap`; keys are validated and must be unique across variables, files and sensitive values; the content hash is an HMAC-SHA256 with an Operator-held key (it is published on workloads, a plain hash could be brute-forced) and ignores the bundle version, so republishing identical content restarts nothing. `delbert-operator crd` prints the CRD. 4 unit tests.
- **Core deliveries** (migration `0021`, module `deliveries`): a delivery names a tenant environment and the identity (the Operator, enrolled as an agent) allowed to fetch it. Administration under `/v1/tenants/{t}/deliveries` (permissions `policies:read`/`policies:write`, audited as `delivery.set`/`delivery.delete`). The Operator fetches `GET /v1/agent/{t}/{agent}/deliveries/{name}` with the usual agent proof (kind `delivery`): variables resolved over global, tenant and the group named like the delivery; listed artifacts as text files; listed secrets decrypted by the Core and re-encrypted to the caller only. A bundle that cannot be complete (missing secret or file, non-UTF-8 or oversized file) is refused with 409/422, never delivered in part; a delivery that does not exist or belongs to another identity is a 404. Integration test `tests/deliveries.rs`; the whole workspace suite passes.
- **Kubernetes baseline**: not below 1.31. `k8s-openapi` 0.28 (the version `kube` 4.2 uses) has `v1_32` as its earliest feature, so the Operator builds against that; it only uses `ConfigMap`, `Secret` and workload objects that are unchanged since 1.31, but this is inference, not yet verified on a 1.31 cluster.
- **Operator loop** (`delbert-operator run`, kube 4.2 `Controller`): identity enrolled once and kept in a Kubernetes `Secret` (created, never overwritten); bundle fetched with the agent proof over HTTPS (Delbert CA only); sensitive values opened with the Operator's age key; `ConfigMap` and `Secret` applied with server-side apply and an owner reference to the binding; the keyed content hash stamped on the pod template of the listed workloads (normal rolling update, only when it differs); status written (on error only `message` changes). One identity serves one tenant; other tenants' bindings get a status message. Periodic resync (default 60 s) is the only trigger. 11 unit tests. Verified by hand on K3s 1.31.14 against a real Core (see below).
- **Operator manifests and image**: `deploy/kubernetes/operator/` (namespace `delbert-system`, CRD generated from the binary, RBAC split so that write access to Secrets is bound per served namespace, single-replica non-root Deployment) and the `operator` target of the `Containerfile`.
- **Verified on K3s v1.31.14** (the minimum version) with Core, PostgreSQL and NATS from the e2e compose: enrollment from the pod and identity reuse after a restart; ConfigMap/Secret content consumed by a pod; rollout on change and none when idle; missing secret reported without touching the objects; other tenant's binding refused with a message; deleted Secret repaired; objects garbage-collected with the binding. No defect found in the loop. Procedure in [TESTING.md](TESTING.md) "Operator on K3s".
- Dependency note: `kube-client` 4.2 requires `smallvec < 1.16`, so `Cargo.lock` pins `smallvec` 1.15.2 (the workspace suite passes with it).
- Not yet: audit event of the applied version, console pages, push instead of polling, leader election, CI end-to-end test ([ROADMAP.md](ROADMAP.md)).

## 2026-10-24 (continued)

### ByteHawks look and layout (console)
- **Layout** after the Paces dashboard reference: fixed navy sidebar with grouped sections (Overview, Fleet, Content, Administration) and icons, sticky top bar (live state, language, theme, user, sign out), off-canvas sidebar below 1024 px (a closed one is `invisible`, so focus never enters it), cards with a header band, KPI cards with icon chips, uppercase table headers with hover rows, soft status badges. Login: brand panel plus form (form only on small screens).
- **Brand**: the logo is shipped as a mask (`public/bytehawks-mark.png`, derived from the supplied artwork) and coloured by the surrounding text colour, so it works on navy and on light surfaces; favicon `src/app/icon.png`. Fonts, self-hosted from npm (`@fontsource-variable/*`, SIL OFL; nothing is loaded from a third party): Space Grotesk for headings, Inter for the interface, JetBrains Mono for code and identifiers.
- **Tokens** (`globals.css`): Deep Tech Navy `#0A192F`, Off-White Slate `#F8FAFC`, Precision Cyan `#0284C7`, Amber Signal `#D97706`, Slate Gray `#475569`, with a dark theme on navy. Two deliberate adjustments for WCAG AA, found by the axe audit and the contrast maths: link text uses `#0369A1` (cyan `#0284C7` on white is 4.1:1; the brand cyan stays for focus rings, icons and the active marker) and amber buttons carry navy text (white on amber is 3.2:1); success green is `#166534` on light.
- Findings fixed on the way: `dl` structure of the KPI cards and keyboard access to scrollable tables (both reported by axe), a wide table pushing the page past the viewport on phones, the logo being redirected to the login page for signed-out visitors. 36 Playwright scenarios pass; the five visual baselines were regenerated.

### Shared artifacts and layered template variables
- **Shared (global) artifacts** (migration `0020`, `globals:read`/`globals:write`): `artifact://name` resolves to the tenant's own artifact, else the shared one; a tenant overrides by uploading the same name. Agents download shared content by hash through their own tenant's endpoint (content stored under the nil tenant id); uploading a shared artifact moves every agent that uses it. The tenant artifact list shows `origin` and `shadows_global`.
- **Variables in layers** (`variables.rs`): shared < tenant < group < agent, over the policy's own defaults and under a resource's own `vars`; **constants** (`locked`) cannot be overridden (refused at write time, ignored and reported at resolution). Resolved by the Core per agent into the signed `vars`. `GET .../agents/{a}/variables` shows where each value comes from and what it hides; `GET .../agents/{a}/render` renders the agent's templates with masked secrets and placeholder facts, reporting undefined variables. Audit records the hash of a value, never the value. Not covered yet: four-eyes approval for variable changes.
- Console: `/shared` (artifacts and variables), variables panel and inherited-artifact badges on the tenant page, origin and template preview on the agent page. Tests: `tests/globals.rs` and unit tests in `variables.rs`; Playwright `shared.spec.ts`.

### Audit detail for drift and correction; proxy row actions
- Agent events now say what was done: `subject` (verb and target, such as `copy /etc/app/db.conf`), `drift` (what differed before the correction) and the time taken. A corrected drift reads `copy /etc/app/db.conf: content differs; corrected and verified in 12 ms`; fields are bounded by the agent and again by the Core, and still carry names only. Older spooled events without the new fields are accepted. The audit page has a Details column that expands each event's fields. Tests: agent derivation, Core `bus.rs`.
- Proxies: each row has "Configuration" (name, state, DNS names, agents, last contact) and "Delete" side by side; the loose list of delete buttons is gone.

### Frontend M4: live status, dashboard, accessibility, performance, visual regression
- Core: `GET /v1/stream` (Server-Sent Events from PostgreSQL `LISTEN/NOTIFY`, notified inside the statements that write so hints arrive after commit and reach every replica; per-user tenant scoping; `resync` after a listener loss) and `GET /v1/overview` (fleet totals and the agents needing attention in one query, tenant-scoped, no cap). Tests `tests/stream.rs`, `tests/overview.rs`; 128 tests pass.
- `web/`: `/api/stream` pass-through and `LiveRefresh` (debounced route refresh, 30 s polling fallback, quiet on form pages, header indicator); real dashboard (health tiles, agents needing attention, proxy health, recent activity, failing content sources; `WEB_STALE_MINUTES`); axe-core audit (one fix: links in running text), keyboard check; JavaScript budget test (200 KiB on the wire per screen, same origin only); visual regression baselines for the login page (light/dark, en/it) and not found. 35 scenarios pass, three runs in a row.
- Security fix: a login submitted before hydration was a native GET carrying username and password in the URL. The submit button is disabled until the page is interactive and the form is `method="post"`; unauthenticated `/api/*` calls get 401 instead of a redirect to the login page.
- Not done, by choice: CodeMirror highlighting in the policy editor (cosmetic; editing already validates live and shows a diff, and an editor widget brings CSP and test costs). Web e2e is not in CI yet (it needs the compose stack with its PKI).

### Certificate authority behind a trait
- `delbert-pki`: new trait `CertificateAuthority` (`cert_pem`, `issue_server`, `issue_client`, `sign_csr`, `sign_proxy_csr`) and `load_backend(name, cert, key)`; the previous `Ca` struct is now the `rcgen` backend, `RcgenCa` (module `rcgen_ca`). `ca::conformance::check` is the checklist any backend must pass (subject and identity chosen by the caller, not the CSR; leaf only; Ed25519 only; authority key identifier; EKU per role; proxy certificates serve both ways; broken, foreign and non-Ed25519 CSRs refused). A test proves the checklist is not vacuous: a backend that lets the CSR decide the identity fails it.
- Core: `AppState.pki` is `Option<Arc<dyn CertificateAuthority>>`; `DELBERT_CA_BACKEND` / `[pki] ca_backend` (default `rcgen`, validated by `--check-config`). No behaviour change for existing installations. The decision on the roadmap row "PKI backend" is: rcgen now; an OpenSSL backend is **not written** (it would add a system library and, on Alpine/musl, a build dependency) and can be added without touching the Core.

### Per-action audit events from agents
- Agents now record what they **do**, not only how the host looks: `resource.changed`, `resource.failed`, `policy.applied`, `policy.rejected`, `events.dropped` (new `delbert-agent` module `events.rs`). Failures that repeat every cycle are recorded once (memo in `state.json`), a missing Core is not an event, details carry attribute names only. At-least-once delivery: a spool directory on the agent (crash-safe files, 2000 at most, oldest discarded with an `events.dropped` event) is emptied by `delbert.event.<t>.<a>` requests that the Core acknowledges after the events are in the audit trail.
- Core: `agent_events.rs`, migration `0019` (`agent_event_ids` for idempotent re-delivery), `delbert.event.*.*` and `delbert.proxy.*.event` responders. Each event becomes an `agent.<kind>` audit event, actor `agent:<tenant>/<agent>`, inside the hash chain. The batch proof covers the events (a proxy cannot alter or add any); 100 events per batch, 1000 per agent per hour. NATS permissions extended in `delbert-natsauth`.
- Proxy: `EventQueue` keeps every batch (up to 5000) until the Core acknowledges it, and tells the agent "stored" only after the write; forwards in order with `delbert.proxy.<s>.event`.
- Tests: agent unit tests (derivation, de-duplication, ordering, spool bounds), proxy queue test, Core `bus.rs` (authentic once, duplicate, other agent's key, altered batch, oversized batch) and `proxies.rs` (forwarded batches: forged, too old, foreign agent, other proxy, re-delivery). NATS tests that share the queue group `core` are now serialized and drain their connection (one of them failed 1 run in 4 when run in parallel). Found while testing: events written in the same millisecond were ordered by random id, now by a counter.
- Verified live (Core, NATS and an agent in containers; then a branch with proxy): events reach the trail; a repeated failure is recorded once; with the Core stopped the event waits in the agent's spool and arrives after the restart without duplicates; with the proxy-Core link cut it waits in the proxy's queue (the agent's spool is already empty) and arrives when the link returns; `GET /v1/audit/verify` stays clean. Full suite passes.

## 2026-10-24

### Roadmap cleanup
- `ROADMAP.md` checked against the code: rows that were done but still marked to-do (policy signing, signing-key distribution and rotation, cookie sessions/MFA/throttling, OIDC SSO, CA rotation, secrets-key rotation, proxy renewal, S3 artifact store, per-agent secret encryption) are now complete or split into done and remaining parts; duplicates removed. Newly recorded gaps: the CA is not behind a trait yet (rcgen only), tenant DELETE and general list pagination are missing.

### Management screens and tenant archive (M2 leftovers)
- Core: `DELETE /v1/tenants/{t}` **archives** a tenant (migration `0018`, `tenants.archived_at`). A physical delete is impossible by design: audit events and policy versions are append-only and reference the tenant. Archiving needs `tenants:delete`, is refused (409) while agents exist, revokes enrollment keys, tenant-scoped API tokens and role assignments, disables the tenant-owned content sources, and writes `tenant.archive`. The tenant disappears from every API (tenant lookups, list, role/SSO mappings, content sync); its name stays reserved. Test: `archiving_a_tenant_hides_it_everywhere_and_keeps_the_audit_trail`. Full suite: 118 tests pass.
- `web/`: **create tenant** (tenants page), **archive tenant** (tenant page, typed confirmation), **agents** (add, edit groups, delete, from the tenant page), **proxies** (register with the one-time enrollment key shown once, delete). Proxy certificate renewal stays proxy-initiated. The pass-through gained those calls. Playwright: 22 scenarios in total pass (the "refused through the UI" examples now use `/v1/secrets/reseal` and `/v1/audit/export`).

### Frontend M3, fifth slice: content sources
- `web/`: **Content** (`/content`, menu entry for `content:read` globally or in a tenant): sources with owner, last sync and error, create/edit (git or directory, branch, sub-directory, owning tenant, poll interval, prune, enabled, write-only access token that is kept when left empty and can be removed), **Sync now** with the result (status, errors, changes with unified diffs) and delete by typing the name. `/content/{name}` shows the sync history and, per sync, the changes and diffs. A failed fetch is reported as an alert and the source row turns to "failing" (the Core records the last error). Tenant users see only their tenant's sources, read-only unless they hold `content:write` / `content:sync`.
- `compose.e2e.yaml` sets `DELBERT_CONTENT_ALLOW_TENANT_GIT=true` (development stack only) so the scenario for tenant-owned sources can create one; the Core keeps it off by default. Playwright: 19 scenarios in total pass. Successful git syncs with diffs are not covered by the web tests (no git server in the stack); they are covered by `tests/content.rs` and the Forgejo check.

### Frontend M3, fourth slice: single sign-on providers
- `web/`: **Single sign-on** (`/sso`, menu entry for `sso:read`): OIDC providers with issuer, client id, write-only client secret (kept when the field is left empty on edit, never rendered back), scopes, groups claim, "refuse sign-in without a mapped role", enabled flag, and the group to (role, tenant or global) mapping editor; the redirect URI to register is shown; a **Test** button runs the Core's discovery check; delete by typing the name. The pass-through gained the provider calls. Playwright: 17 scenarios in total pass (the issuer in the test is unreachable on purpose: the test button reports a failure instead of breaking the page).

### Frontend M3, third slice: tenant access and approval
- `web/`: the tenant page gained an **Access and approval** card: the four-eyes approval switch (`tenants:settings`) and the tenant's role assignments (assign, edit, remove; only roles that are not global-only are offered; the Core still limits a delegated administrator to what they hold). The pass-through gained `PUT .../settings` and `PUT .../assignments/{user}`. Playwright: 16 scenarios in total pass.

### Frontend M3, second slice: profile
- `web/`: **Profile** (`/profile`, linked from the signed-in name): TOTP set-up (secret and `otpauth://` URI shown, confirmation with a code, recovery codes shown once) and disabling (password plus code); the user's sessions with revocation of the others; API tokens (name, scope global or one tenant, lifetime, permissions limited to what the user holds in that scope, token shown once, revoke). No QR code is rendered: it would add a dependency, and the secret can be typed into any authenticator. The pass-through gained `/v1/me/mfa/*`, `/v1/me/tokens` and `/v1/me/sessions`. Playwright: `e2e/profile.spec.ts` (TOTP helper shared in `e2e/totp.ts`); 15 scenarios in total pass.

### Frontend M3, first slice: users and roles
- Core: `GET /v1/permissions` lists every permission and whether it is global-only (same gate as the role list); the UI builds the permission matrix from it instead of hard-coding it. `web/openapi.json` and the generated client regenerated.
- `web/`: **Users** (`/users`: create with an optional first assignment, edit role assignments per tenant or global, activate/deactivate, set password, reset MFA, revoke sessions, delete by typing the name) and **Roles** (`/roles`: built-in roles read-only; custom roles edited in a resource-by-action matrix with a per-resource "all" (`resource:*`); global-only permissions are disabled for tenant-scoped roles). The menu entries appear only for users holding `users:read` / `roles:read` globally; the Core enforces everything regardless. The allow-listed pass-through gained the user and role calls. Playwright: `e2e/governance.spec.ts` (13 scenarios in total pass against the live stack; the pass-through test now uses `/v1/proxies` as its example of a refused call).

### CI
- `.github/workflows/ci.yml`: jobs run in Alpine containers (`rust:1.99-alpine`, `node:22-alpine`, `postgres:17-alpine`; the hosted runner itself stays Ubuntu). The whole workspace test suite and the web build were verified on Alpine/musl locally. Rust job (PostgreSQL 17 service, `nats-server` from Alpine with JetStream, `cargo clippy --workspace --all-targets`, `cargo test --workspace`), web job (`npm ci`, typecheck, production build), image job (Containerfile targets `core`, `agent`, `proxy`, `tools`, `web`; build only, no push). Clippy warnings are reported but not fatal (about 50 existing, none of them errors); `cargo fmt --check` is not enforced because the tree was never formatted with rustfmt (a mass reformat is a separate decision). Not run on GitHub yet.

## 2026-10-23

### Design
- Added `RBAC.md` (tenant-scoped roles, `resource:action` permissions, built-in roles, optional per-tenant four-eyes approval with an active-version pointer, cookie sessions, MFA, throttling, API tokens, audit browsing), `FRONTEND.md` (Next.js + Tailwind with a backend-for-frontend, generated client, screens, milestones) and `STATUS.md` (state, how to run, decisions, limits, working agreements for the next session).

### Authentication hardening
- Migration `0013`. Cookie sessions with CSRF (double-submit token stored hashed), idle timeout, listable/revocable sessions; TOTP MFA with sealed secret, replay protection and recovery codes, optional or mandatory (`DELBERT_MFA_REQUIRED`); login throttling per (user, address), address and user; admin reset of MFA/sessions. Tests in `tests/auth.rs`. See [API.md](API.md).

### Frontend M2
- Policy editor (`/tenants/{t}/policies/new`, `.../{name}/edit`): validates as you type through the new `POST /v1/tenants/{tenant}/policies/validate` (same checks as a save, stores nothing, no audit event), shows the next version number, whether it will be a draft, and a line diff against the live version. Version steps from the policy page (submit, approve, reject, activate, rollback) appear only where role and state allow; the Core still decides. Enrollment keys (create, shown once, revoke), write-only secrets and artifact upload on the tenant page. `GET .../versions/{v}` now includes `approval_required`.
- Mutations from the browser go through `/api/core/...`, an allow-list of the calls the UI makes (everything else is a 404), same-origin only, session added server side. Browser uploads are limited by the Next.js proxy body limit (10 MB by default); use the API for larger artifacts.
- Fix: listing versions or opening one of a policy that was never activated (a draft under approval) failed with a 500.
- Playwright: editor, four-eyes flow with two users, keys/secrets/artifacts, pass-through restrictions (11 scenarios in total).

### Frontend M1
- Read-only views in `web/`: tenants (agents, policies, artifacts, secret names), fleet-wide agent list with state filter and agent detail, policy source with versions and approval history, proxies, audit browser (filters, keyset paging, hash-chain status). Sections a role does not cover show a notice instead of failing. Two more Playwright scenarios (administrator browse; tenant-scoped viewer). Core fix: the audit filters were documented as path parameters in the OpenAPI document; they are now query parameters (`web/openapi.json` regenerated).

### Frontend M0
- `web/`: Next.js 16.4.2 (App Router), React 19.3.1, Tailwind CSS 4.3.3, TypeScript 5.9; backend-for-frontend with the Core session in an encrypted HttpOnly SameSite=Strict cookie (`jose`), `Origin` check on mutations, per-request CSP nonce in `proxy.ts`, login with MFA and SSO callback/exchange, IT/EN (`next-intl`), light/dark/system theme, typed client generated from the Core's OpenAPI (`delbert-core --print-openapi`), dashboard skeleton. Containerfile target `web`, `web` service in `compose.e2e.yaml`, `deploy/kubernetes/web.yaml`. Playwright tests (security headers, login/logout, language/theme, cross-origin refusal, TOTP login) pass against the live stack. See [web/README.md](../web/README.md).

### Rotations (CA, secrets key, proxy certificate, NATS issuer)
- Internal CA rotation with overlap: CA bundles (`delbert-pki::bundle`), in-band announcement (`ca_add`, `ca_remove`, `renew_issued_before` in the signed trust update), agents report trusted CAs and their certificate's issuer, `GET /v1/pki/ca`; enrollment and renewal hand out the bundle. Verified live (announce, switch with forced renewal, retire).
- Secrets-key rotation: `SecretsKeys` (current + old), `GET /v1/secrets/key`, `POST /v1/secrets/reseal` over tenant secrets, TOTP, SSO and git tokens (migration-free).
- Proxy certificate renewal with a new key: `POST /v1/proxies/{site}/renew`, migration `0017` (previous key), callout and proofs accept the previous key; the proxy renews itself, installs atomically and restarts.
- NATS issuer switch procedure verified live. New permission `keys:write`. `compose.e2e.yaml` takes the CA, leaf certificates, NATS CA file and issuer from `E2E_*` variables.
- Agent and proxy enrollment accept a CA bundle from the Core as long as it contains every CA they were given.

### Guides and deployment files
- `docs/quickstart.md` (verified from scratch: keys, stack, tenant, artifact, policy, enrollment, convergence, change, drift, audit) and `docs/install.md` (components, keys, PostgreSQL, NATS, Core configuration, Kubernetes/K3s, Podman, agents with systemd, proxy, integrations, backup/restore, upgrades, troubleshooting, known limits).
- `deploy/kubernetes/` (kustomization: namespace, NATS StatefulSet, Core Deployment; not run on a cluster yet), `deploy/systemd/` (agent unit and environment example), `examples/quickstart.yaml`, Containerfile targets `tools` (delbert-pki, delbert-sign) and the existing images documented.

### Signing-key rotation
- Signed policies can carry a `trust` update (keys to add, key ids to remove) that agents apply to `trusted-keys.txt` after verifying the signature, with fail-closed rules; agents report their trusted key ids; `GET /v1/signing/keys` shows readiness; `DELBERT_SIGNING_PUBLISH_KEYS` / `DELBERT_SIGNING_RETIRE_KEYS`. Procedure and the state of every other rotation in [ROTATION.md](ROTATION.md). Verified live with a Core and an agent in containers; `compose.e2e.yaml` now takes the signing key from `${E2E_SIGNING_KID}` and mounts `./dev` at `/keys`.

### Content sources
- Migration `0016`; `content.rs`: directory and git sources (platform- or tenant-owned), whole-snapshot validation, diffs, apply through the normal paths, ownership (409 in the API), prune, history, background poller. Policy/artifact writes were factored into `store_policy_version` / `store_artifact`. Tests in `tests/content.rs`, and against Forgejo 11 with a private repo + token. The container image now carries `git`.
- Build cache: `[profile.dev] debug = "line-tables-only"` (the cargo volume had grown to 36 GB; now ~2 GB).

### Single sign-on (OIDC)
- Migration `0015`; providers, group mappings, authorization code + PKCE through `openidconnect` 4 (rustls, no OpenSSL), one-time code exchange, no account takeover by name, `DELBERT_LOCAL_LOGIN=admins` for break-glass. Tested with a mock provider (`tests/sso.rs`: PKCE, nonce, replay, mapping, local-name clash) and end to end against Keycloak 26.4 in Podman.

### Configuration file and content sources
- Core configuration file (TOML) layered under the environment, strict keys, `--check-config` (`config.rs`, example in `deploy/`). Proxy to follow.
- Design of repository-backed content (`CONTENT.md`): `directory` and `git` sources (local Forgejo/Gitea component or a public remote), snapshot validation, diffs, versions, ownership.

### API tokens
- Migration `0014`: scoped, expiring, revocable tokens that never exceed their owner (`tests/auth.rs`).

### Artifact storage
- Artifact content no longer lives in PostgreSQL (migration `0012` drops `artifacts.content`; development databases must re-upload). New `blobs` module on `object_store` 0.12 (Apache-2.0): local directory or S3-compatible, keys `artifacts/<tenant id>/<sha256>` (content-addressed, idempotent). Content is written before its metadata row; downloads are streamed and hashed on the way out, so a corrupted object aborts instead of being served; the limit rises to 64 MiB. Verified against Garage v2.1.0 in Podman (`tests/blobs.rs` runs against S3 when `S3_TEST_*` is set). See [API.md](API.md).

### Audit API
- `GET /v1/audit` (filters, keyset pagination, tenant scoping) and `GET /v1/audit/export` (NDJSON with hashes, self-audited). Tests in `tests/audit_api.rs`.
- New crate `delbert-fs`: the crash-safe write helper is now shared; proxy queue/allow-list/caches, agent identity files, artifact staging and the PKI CLI use it too. Private keys are no longer briefly readable (created 0600 instead of chmod after write).

### Hardening
- `unsafe_code = "forbid"` workspace-wide (there was no `unsafe` already; now enforced by the compiler).
- Crash-safe file replacement for `file`/`copy`/`template`/`line_in_file` and the agent state/cache: the temporary file used a fixed, predictable name, was created with default permissions (secret content readable before `chmod`) and was never fsynced. Now `fsutil::replace_file`: unique name created exclusively with mode 0600, `fchown` then `fchmod`, `fsync`, atomic `rename`, directory `fsync`, stale temporaries swept.
- Signed policy verification also rejects `expires_at <= issued_at`. Verified unchanged: the signed payload is the JCS-serialized effective policy (never raw YAML); signature, target, expiry/validity window and anti-rollback (version lower than the last applied) are checked before `Ok` is returned.

### RBAC v2 (part 1)
- Migration `0010`: role `scope`, `user_roles.tenant_id`, new `resource:action` permissions (custom v1 roles are mapped), built-in roles `platform-admin` (was `admin`), `tenant-admin`, `operator`, `approver`, `auditor`, `viewer`.
- Authorization is tenant-aware: `CurrentUser::tenant()` resolves the tenant and checks the permission in scope (404 when the caller has no role there); global-only permissions never come from a tenant-scoped assignment; `GET /v1/tenants` lists only reachable tenants.
- Users carry `assignments` (`role`, optional `tenant`) instead of `roles`; `/v1/me` shows assignments and per-tenant permissions; delegated `GET/PUT /v1/tenants/{t}/assignments`, limited to what the delegate holds. Breaking change of the API (unreleased project). Tests: scope matrix and delegation (`tests/rbac.rs`). See [API.md](API.md), [RBAC.md](RBAC.md).

### RBAC v2 (part 2): policy approval
- Migration `0011`: `tenants.approval_required`, `policies.active_version`, append-only `policy_version_events`. The compiler now uses the active version, not the latest.
- Per-tenant optional four-eyes: upload makes a draft, then `submit` → `approve`/`reject` (author and submitter excluded, no override) → `activate`; `rollback` to a previously approved version needs `policies:approve`. Without approval an upload goes live at once. Settings endpoint; switching the control off needs a global grant and no pending versions. Version list/detail with events. Tests in `tests/approval.rs`.

### Code
- Cargo workspace (Rust edition 2024) with `delbert-policy`, `delbert-core`, `delbert-agent`.
- `delbert-policy`: typed YAML model (`file`, `copy`, `line_in_file`, `package`, `service`), JSON Schema, validation (duplicate ids, single verb, dependencies, handlers, cycles, paths, modes) with 6 tests.
- `delbert-core`: Axum `/healthz`, SQLx migration `0001` (tenants, append-only `audit_events` enforced by triggers).
- `delbert-agent`: engine (`check`/`apply`, dependency ordering, handlers, verify-after-apply, skip on failed dependency) with `file`, `copy`, `line_in_file`; atomic writes preserving mode/owner; CLI `check`/`apply` with `--root` sandbox and exit codes 0/1/2; 8 tests; `examples/app-baseline.yaml`.
- `delbert-policy`: intra-policy conflict detection by resource key (path, package/service name; handlers exempt), `..` rejected in paths.
- **Proxy** (`delbert-proxy`, new; `delbert-natsauth`, new shared crate): branch-office relay as an application-level proxy, so the site network never connects to the Core. Core side: `proxies` table (migration `0009`), admin API and one-time enrollment (certificate usable as client and server), agents enrolled through a proxy are assigned to it, relay/agents/report subjects with acknowledgements, forwarded reports judged as of the proxy's reception time and never overwriting newer ones, artifact fetch for proxies, callout rules for proxy certificates, new permission `proxies:write`. Proxy side: local callout from a disk-persisted allow-list, request relay with proof checks and cached answers, report queue (latest per agent), enrollment relay, artifact cache verified by hash. Verified in containers on an isolated network, including a cut link ([docs/PROXY.md](docs/PROXY.md), [docs/TESTING.md](docs/TESTING.md)).
- NATS clients (proxy, agents) ping every 10 s: recovery after an outage dropped from 91 s to 9 s; an agent without a policy retries after 5 s.
- Disk: dev builds use `CARGO_INCREMENTAL=0` (the cache volume had grown to 29 GB).
- Fixed an intermittent failure of the test suite on a fresh PostgreSQL cluster: migration `0005` created the `delbert_app` role with a check-then-create that races when two databases of one cluster migrate together; it now creates and tolerates "already exists". (`0005` was edited in place because the project is unreleased: databases created before this change must be recreated.)
- NATS authorization callout (`bus_auth.rs`): identity from the client certificate, checked against the key on record, confined permissions per agent and for the Core, user JWT with an expiry (`DELBERT_NATS_SESSION_SECS`), verified against a real NATS server; `deploy/dev/nats-callout.conf`; `delbert-pki nats-issuer`.
- Certificate renewal with key rotation (`delbert.req.<t>.<a>.renew`, migration `0008` keeps the previous key until the new one is used), atomic key/certificate install with crash recovery, automatic reconnect, minimum one hour between renewals; revocation takes effect at NATS when the session expires. Agents use a per-agent inbox prefix; `probe` example to test the permissions; fixed the callout reading the certificate from `verified_chains`.
- `delbert-pki` (new): internal CA, CSR signing (subject and identity URI chosen by the Core, Ed25519 only, proof of possession verified), server/client certificates with Authority Key Identifier, agent request proofs (`authn`), `delbert-pki` CLI.
- Enrollment: `enrollment_keys` (hashed, expiring, limited uses, revocable), `POST /v1/enroll`, `delbert-agent enroll` and unattended enrollment from `run`; identity stored under `identity/` (keys 0600); agent deletion revokes.
- mTLS: NATS requires client certificates from the Delbert CA; Core and agents connect with them; Core API served over HTTPS. Requests and reports carry signed proofs checked against the certified public key (60 s window).
- Secrets: write-only store sealed with the Core's age key, per-agent re-encryption in the effective policy, decrypted on the agent and exposed to templates as `secrets.*`; never logged or audited. Artifacts: immutable versions, pinned by SHA-256 in the signed policy, downloaded by hash over HTTPS with an agent proof, verified and cached; missing artifacts/secrets are reported in `conflicts`.
- `docs/API.md`, `docs/TESTING.md`, `compose.e2e.yaml`, `deploy/dev/nats-tls.conf` updated; new permission `secrets:write`.
- `delbert-core`: users, roles and sessions (Argon2id, hashed session tokens, `*` safeguard, custom roles), static admin token removed; OpenAPI + Swagger UI (utoipa); typed API responses; least-privilege runtime DB role (`delbert_app`, migrations `0004`/`0005`) with separate migration connection; NATS bus (notifications, request/reply policy pull, reports into `agent_reports`); graceful shutdown. Tenant/agent names restricted to NATS-safe tokens.
- `delbert-agent`: `run` daemon (pull over NATS, verify, apply, report; periodic and notification-driven cycles; cached policy while the Core is down; graceful shutdown); `package` refreshes the index once and retries a failed install.
- `Containerfile` (core and agent images), `compose.e2e.yaml`, `docs/TESTING.md`: end-to-end run with Core + two agents in Podman; fixes found by it (apt index refresh, SIGTERM handling).
- `delbert-core`: library + binary; REST API with admin bearer token (constant-time compare, required at startup), migration `0002` (agents, policies, immutable `policy_versions`), policy compiler (id namespacing, merge of identical resources, conflict strategies `priority`/`error`, dependents of dropped resources blocked, variable conflicts), signing of effective policies, hash-chained audit with advisory-lock serialization and `verify`; 9 unit + 4 API integration tests against PostgreSQL; verified end to end (Core API → signed policy → agent apply, tampering and wrong-agent rejected).
- `docs/API.md` added; `compose.yaml` passes admin token, signing key and conflict strategy to the Core.
- `delbert-wire` (new): `EffectivePolicy`, JCS canonicalization (own implementation, tested incl. UTF-16 key order), compact JWS EdDSA signing/verification (rejects tampering, wrong key, `alg: none`, unknown kid, non-canonical payload, expiry, wrong agent, rollback, invalid resources); `delbert-sign` CLI.
- `delbert-agent`: `check-signed` / `apply-signed` with trusted keys file and anti-rollback state file; `template` (MiniJinja, strict undefined, rendered on the agent, `vars` + `facts`), `package` (apt/dnf/zypper/apk), `service` (systemd; `restarted`/`reloaded` only on handlers); `Runner` abstraction (argv only, no shell; refused in sandbox roots); verified with real `apt` in a throwaway container.
- `delbert-policy`: `template` verb, package/service name validation (no option injection), service rules.
- `compose.yaml` for Podman development (PostgreSQL 17, RabbitMQ 4, Core built in a `rust:1` container).

### Design changes
- NATS JetStream is now the only message bus (RabbitMQ and the `MessageBus` trait removed); `compose.yaml` runs NATS instead of RabbitMQ.
- YAML is authoring-only; agents receive per-endpoint effective policies as canonical JSON (JCS), Ed25519/JWS-signed, with sensitive fields encrypted per agent; CBOR/COSE kept as alternative.
- Conflict handling between policies: resource keys, strategy chain (`error`, `specificity`, `priority`, `merge`), per-resource/policy/global settings and resolution records, impact preview (see `ABSTRACT.md` §3, `POLICY.md`).

### Documentation
- Rewrote `ABSTRACT.md`: selectable RabbitMQ/NATS bus, internal PKI (rcgen with OpenSSL fallback), "stateless" agent definition, host agent + in-cluster Operator for Kubernetes, SQLx instead of SeaORM, utoipa for OpenAPI, new PKI and NIS2 audit sections.
- Aligned `CLAUDE.md`: new stack, RBAC/multi-tenant/audit features, control plane production limited to Kubernetes/K3s, agent packaged natively; fixed typos.
- Added execution principle (server never executes commands, only agents do) and YAML policy format to `ABSTRACT.md`, `CLAUDE.md`, `SCOPE.md`, `ROADMAP.md`.
- Defined policy signing (Ed25519, `core`/`external` modes, versioned, expiring) and the restricted `command` resource; chose `serde_yaml_ng`, `schemars`, `ed25519-dalek`.
- Added `POLICY.md`: draft v0.1 YAML policy format with an Ansible-inspired verb subset (Linux + containers), MiniJinja templating, handlers, check/apply contract; phased plan with Windows deferred to phase 2 and its study items.
- Populated `SCOPE.md`, `DESIDERATA.md`, `ROADMAP.md`.
