# Delbert - Policy Format (YAML)

**This is the authoring format for administrators.** The Core compiles it into per-endpoint *effective policies* (canonical JSON, JCS RFC 8785, Ed25519/JWS-signed, sensitive fields encrypted per agent) and sends only that to agents; agents never see YAML. Declarative, Ansible-inspired resource vocabulary. Unlike Ansible, a policy describes a **desired state** that the agent converges continuously (check → apply only if drifted), never a one-shot task list. See [ABSTRACT.md](ABSTRACT.md) §3 for signing and the execution principle (agents only).

Status: **draft v0.1**, phase 1 = Linux + containers. Windows (preview): see [Windows (phase 2)](#windows-phase-2) and [WINDOWS.md](WINDOWS.md).

## Structure

```yaml
apiVersion: delbert/v1
kind: Policy
metadata:
  name: web-baseline
  tenant: example
  version: 12            # monotonic, set and signed by the Core
spec:
  target:                # who receives it
    groups: [web]
    when: "facts.os_family == 'debian'"
  vars:
    app_port: 8080
  resources:
    - id: nginx-pkg
      package: { name: nginx, state: present }

    - id: nginx-conf
      template:
        src: artifact://nginx.conf.j2     # artifact, hash pinned by the Core
        dest: /etc/nginx/nginx.conf
        owner: root
        group: root
        mode: "0644"
      depends_on: [nginx-pkg]
      notify: [nginx-reload]

    - id: nginx-svc
      service: { name: nginx, state: started, enabled: true }
      depends_on: [nginx-pkg]

    - id: nginx-reload
      handler: true                       # runs only when notified
      service: { name: nginx, state: reloaded }
```

Rules:

- Each resource has a unique `id` and **exactly one** verb key.
- Order is top-to-bottom, overridden by `depends_on`. Cycles are rejected at validation.
- `notify` triggers a `handler: true` resource only if the notifier changed something.
- `when` (per resource) is a MiniJinja expression over `facts` and `vars`, evaluated **by the agent on its own host**; no function can run commands or read files. False: the resource is `not_applicable` (counts as compliant) and so are the resources that depend on it. An expression that cannot be evaluated (an undefined name; test with `facts.custom.x is defined`) **fails** the resource: it is never applied or dropped by guess. `target.when` (whole policy) is not supported: use groups. See "Facts".
- `remediation` (service resources, usually the restart handler): `verify`, `on_failure: none|stop|rollback`, `stop {graceful_seconds, kill}`, `start`: what the agent verifies after a change and what it does when the service does not come up (clean stop, rollback of the whole policy to the last known good, forced kill only if declared). See [REMEDIATION.md](REMEDIATION.md).
- `spec.target`: `groups` (agents in any of them), `agents` (agents by name, a policy for one host); both empty = every agent of the tenant. When the policy comes from a repository the folder sets it ([REPOSITORY.md](REPOSITORY.md)). `target.when` is not supported.
- `keep_if_absent_in_policy: true` (file, copy, template, get_url, cron, sysctl, block_in_file, mount): the agent keeps the path when a later version no longer declares it; by default it removes what it had applied. See [REMEDIATION.md](REMEDIATION.md).
- Artifacts (`artifact://`) are referenced by name; the signed policy pins their SHA-256.
- Unknown keys are errors (typed deserialization, `deny_unknown_fields`).

## Limits of the YAML document

A policy (and the variables and tenant files of a content repository) may contain at most 2000 `[` and `{` characters in total; more is refused with "YAML too complex". The parser slows down quadratically with the nesting of flow collections, so the bound keeps one request from stalling the Core. Real files have a handful; put large inline text (JSON, configuration) in an artifact and reference it with `artifact://`. The request body limit (2 MiB by default) applies on top.

## Verbs (phase 1)

| Verb | Purpose | Main parameters | Ansible analogue |
|------|---------|-----------------|------------------|
| `file` | Path state | `path`, `state` (file, directory, link, absent), `owner`, `group`, `mode`, `target` | file |
| `copy` | Static file from artifact, inline or a tenant secret | `src`/`content`/`content_secret` (+ `content_secret_field`), `dest`, `owner`, `group`, `mode` | copy |
| `template` | Rendered file | `src`, `dest`, `vars`, ownership/mode | template |
| `line_in_file` | Ensure a line is there, or (`state: absent`) that it is not | `path`, `line`, `regexp`, `state`, `insert_after`/`insert_before` | lineinfile |
| `block_in_file` | Ensure a marked block (**implemented**) | `path`, `block`, `marker`, `state` | blockinfile |
| `get_url` | Download (**implemented**, see "Downloads") | `url`, `dest`, `sha256` (**mandatory**), ownership/mode | get_url |
| `package` | OS packages | `name`, `state` (present, absent, latest); backend auto-detected (apt, dnf, zypper, apk) | package |
| `service` | Service manager (systemd) | `name`, `state` (started, stopped, restarted, reloaded), `enabled` | service |
| `user` / `group` | Local accounts (**implemented**, see "Users and groups") | `name`, `state`, `uid`/`gid`, `group`, `groups`, `shell`, `home`, `comment`, `system`, `create_home` | user, group |
| `sysctl` | Kernel parameter (**implemented**) | `key`, `value`, `persist` | sysctl |
| `cron` | Scheduled job (**implemented**, off by default: see "Scheduled jobs") | `name`, `schedule`, `user`, `command` (argv), `env`, `state` | cron |
| `mount` | Filesystem in `/etc/fstab` and mounted (**implemented**, see "Mounts") | `path`, `src`, `fstype`, `opts`, `state` (mounted, present, unmounted, absent), `dump`, `passno` | mount |
| `command` | Restricted exec (**implemented**, off by default: see "Commands") | `argv`, `creates`/`onlyif`/`unless`, `user`, `timeout_seconds`, `cwd`, `env` | command |
| `tls_watch` | Read certificate files and report them to the inventory (**implemented**, read-only, see "Certificates") | `paths`, `warn_before` | - |
| `certificate` | Obtain and renew a certificate from an ACME CA, on the host (**implemented**, HTTP-01 and DNS-01, see "Certificates") | `issuer`, `domains`, `key_type`, `http01` or `dns01`, `cert_path`, `key_path`, `owner`, `group`, `mode`, `renew_before` | community.crypto.acme_certificate |
| `container` | Docker/Podman container (**implemented**, see "Containers") | `name`, `image` (digest recommended), `state`, `ports`, `volumes`, `env`, `env_from`, `secret_from`, `restart`, `command`, `engine` | docker_container |
| `container_volume` / `container_network` | Docker/Podman objects | `name`, `state`, driver options | docker_volume/network |

Notes:

- `template` uses **MiniJinja** (Jinja2-compatible, Apache-2.0), sandboxed: no file, env or exec access. Rendering happens **on the agent**, so secrets in `vars` never need to be rendered by the server.
- `line_in_file`/`block_in_file` are idempotent by construction (regexp match or marker); they never append blindly. See "Lines and blocks".
- `get_url` without `sha256` is rejected at validation.
- `command` is the only verb that runs arbitrary programs; all others use native implementations.
- Kubernetes objects are not a host verb: they are managed by the in-cluster Operator via CRDs (`kube-rs`), using the same signed-policy mechanism.

## Conflicts

Several policies can reach the same endpoint. Each verb defines a **resource key** (identity of what it governs):

| Verbs | Key |
|-------|-----|
| `file`, `copy`, `template`, `get_url` | absolute path (shared namespace) |
| `line_in_file` | path + `regexp` (or the line itself) |
| `block_in_file` | path + `marker` |
| `package`, `service` | name |
| `user`, `group` | name (each in its own namespace) |
| `sysctl` | key |
| `cron` | name |
| `mount` | mount point |
| `command` | none (a command is identified by its resource id) |
| `container*` | kind + name |

Same key and identical normalized parameters → merged. Same key, different parameters → **conflict**. Disjoint parts of one object (different lines of one file) do not conflict. Resolution happens only in the Core (the agent receives a single, already resolved, signed policy).

Resolution settings (implemented 2026-12-07):

```yaml
spec:
  priority: 100                 # used by the `priority` strategy
  conflict:
    strategy: [specificity, priority, error]   # this policy's chain
  resources:
    - id: motd
      conflict: { strategy: [priority], priority: 500 }   # this resource's chain and priority
      copy: { ... }
```

Strategies, tried in the order of the chain until one side is left:

| Strategy | Keeps |
|----------|-------|
| `specificity` | the more specific target for the agent being compiled: a policy naming it in `target.agents`, over one reaching it through `target.groups`, over one for the whole tenant (dynamic groups, `target.when`, are not supported yet) |
| `priority` | the higher priority: the resource's `conflict.priority`, else the policy's `spec.priority` (default 0) |
| `error` | nothing: the conflicting key is not applied, the rest is (default, and always the implicit last resort) |

`merge` is not offered: no verb declares a merge.

Which chain applies to a conflict, from the strongest setting to the weakest:

1. **Resolution record**: an administrator's decision for one conflict (`what` as the compiler reports it, e.g. `path '/etc/motd'` or `variable 'port'`) on one agent, a group or the whole tenant, naming the winning policy, with a reason and an optional expiry. The most specific record holds (agent, group, tenant), then the newest. A record that names neither side is ignored. With `approval_required` on the tenant a new or changed record waits for a second person (`policies:approve`). CRUD at `/v1/tenants/{t}/resolutions` ([API.md](API.md)), audited `resolution.*`.
2. **Resource** `conflict.strategy`.
3. **Policy** `spec.conflict.strategy`.
4. **Tenant** default chain (`/v1/tenants/{t}/settings`, `conflict_strategy`), else the Core's (`DELBERT_CONFLICT_STRATEGY`).

When both sides set a chain at the same, highest level and the chains differ, neither is applied (fail closed: `error: the two sides set different conflict strategies`). Each conflict is resolved pairwise and reported in `conflicts` with what decided (`record #7: kept web/motd`, `specificity: kept host/motd`, ...). Conflict settings never reach the agent: the Core removes them from the compiled policy.

**Impact preview:** `POST /v1/tenants/{t}/policies/validate` (and the console's editor) compiles every agent of the tenant (at most 1000) with and without the candidate version and lists the conflicts it would add or remove on each.

Within a single policy the same rules are already enforced at validation time: two resources on the same key are rejected (`file`/`copy`, `copy`/`copy`, `copy`/`line_in_file` on one path; same `package` or `service` name; `line_in_file` with the same `regexp`/line). `file` plus `line_in_file` on one path is fine, and handlers are exempt from the check.

## Agent semantics (implemented)

- `file`: `state: file` creates an empty file if missing; `absent` removes files, links and **empty** directories only (never recursive).
- `copy`/`line_in_file` write atomically (temp file + rename) and keep the existing mode/owner unless the policy sets them. `line_in_file` needs the file to exist (except `state: absent`).
- Owner/group names are resolved from the local `/etc/passwd` and `/etc/group` (numeric ids accepted); NSS sources such as LDAP are not consulted yet.
- Resources whose dependency failed, was skipped or is unsupported are `skipped`. In check mode a resource that cannot be evaluated because a dependency has not converged is reported as drift.

## Packages, services, templates (implemented)

- `package`: backend auto-detected (apt-get, dnf, zypper, apk) through the command runner; `present`/`absent` implemented, `latest` returns an error for now. Names are restricted to a safe character set (no leading dash).
- `service` (systemd): `started`/`stopped` and `enabled` are states; `restarted`/`reloaded` are one-shot actions allowed **only on handlers**, otherwise they could never converge.
- `template`: MiniJinja, rendered on the agent with `vars` (see "Variables" below) and `facts` (see "Facts"). Undefined variables are errors; no loader, no file or command access. Trailing newlines are preserved.
- System commands are executed as argv vectors (no shell) and are refused when the agent runs with a sandbox `--root`.

## The command line

One executable of the agent, three names. The name it is started with chooses the commands:

| Name | Commands | Meaning |
|------|----------|---------|
| `delbert`, `dg` | `apply`, `apply-signed`, `enroll`, `run`, `service` (Windows) | **imperative**: they change the host or its identity |
| `overlook` | `validate`, `schema`, `check`, `check-signed` | **analysis**: they look, report drift and change nothing |
| `delbert-agent` | all of the above | the full name: services, containers and scripts keep using it |

```sh
overlook validate policy.yaml        # does it parse and validate?
overlook check policy.yaml           # what would change? exit 0 compliant, 2 drift, 1 failure
dg apply policy.yaml --root /tmp/try # converge a sandbox directory (same as: delbert apply ...)
overlook check-signed policy.jws --trusted-keys trusted-keys.txt --agent-id web-01 --tenant acme
```

**Unsigned files.** A managed host applies only policies signed by the Core: `apply-signed` and the agent service. `delbert apply file.yaml` on the real system is refused (exit code 3) unless the local configuration allows it (`DELBERT_ALLOW_LOCAL_POLICY=true` in `/etc/delbert/agent.env`, or `--allow-local-policy`); with `--root <directory>` it always works, because a sandbox root cannot touch the host. `overlook check file.yaml` is never refused: it changes nothing.

A command of the other family is refused with a pointer and **exit code 64** (`overlook apply` → "use `delbert apply` or `dg apply`"), so a habit cannot change a host by accident, and a read-only job (monitoring, a pipeline) can be given `overlook` alone. Exit codes: 0 compliant, 1 failure, 2 drift, 3 signed policy rejected, 64 wrong family of command.

"Looking" has one caveat: `check` runs the **guards** of `command` resources (`onlyif`, `unless`), which are programs of the local allow-list that must not change anything (see "Commands"); everything else in `check` only reads (`get_url` compares the hash and downloads nothing, `package` and `service` only query).

The aliases are symlinks to `delbert-agent` (deb/rpm, the container image, the `.tar.gz`) or copies of it (Windows MSI and zip, which also put the install folder on `PATH`). The Core, the proxy and the key tools keep their own names (`delbert-core`, `delbert-proxy`, `delbert-pki`, `delbert-sign`). Checking `dg` and `overlook` against distribution packages was not conclusive: on a host that already has a command of that name the symlink will collide; call `delbert-agent` there.

## Lines and blocks

```yaml
- id: no-root-ssh              # make sure a setting is there, replacing whatever the line said
  line_in_file: { path: /etc/ssh/sshd_config, regexp: '^#?\s*PermitRootLogin\b', line: "PermitRootLogin no" }
- id: no-debug                 # remove a configuration line: every line that matches goes
  line_in_file: { path: /etc/app/app.conf, regexp: '^\s*debug\s*=', line: "", state: absent }
- id: no-legacy-host           # without regexp: the exact line
  line_in_file: { path: /etc/hosts, line: "10.0.0.9 legacy", state: absent }
- id: backends                 # several lines kept together between two markers
  block_in_file:
    path: /etc/hosts
    marker: "# {mark} app backends"
    block: |
      10.0.0.1 db
      10.0.0.2 cache
```

- `line_in_file` with `state: absent` removes all the lines matching `regexp` (or equal to `line`); `line` is required by the format and ignored when a `regexp` is given. A missing file is compliant.
- `block_in_file` writes `block` between a BEGIN and an END line made from `marker` (`{mark}` is replaced; default `# {mark} DELBERT MANAGED BLOCK`). The block is replaced in place when the markers exist and appended at the end otherwise; `state: absent` removes it with its markers. Give each block of a file its own marker: two blocks with the same marker are a conflict. A BEGIN without its END fails the resource (the file is not guessed at). The file must exist (`file` creates it); a `copy`/`template` of the same path is a conflict.
- Neither is removed when it leaves the policy (unlike files, downloads, cron jobs and sysctl boot files): declare `state: absent` for a version, then drop the resource.

## Users and groups

```yaml
- id: deploy-group
  group: { name: deploy, gid: 1800 }
- id: deploy-user
  user: { name: deploy, uid: 1800, group: deploy, groups: [www-data], shell: /bin/bash, home: /home/deploy, comment: "Deploy user", create_home: true }
  depends_on: [deploy-group]
- id: former-employee
  user: { name: jdoe, state: absent }
```

- Local accounts only: the state is read from `/etc/passwd` and `/etc/group`, changes go through `groupadd`/`groupmod`/`groupdel` and `useradd`/`usermod`/`userdel` (argv, no shell), which keep `shadow` and `gshadow` consistent. LDAP/AD accounts are neither seen nor touched. The tools must be installed (they are on every mainstream distribution; on Alpine add the `shadow` package).
- **No password is ever set:** a new account is locked for password login. Give access with keys (`copy` to `~/.ssh/authorized_keys`) or `sudo` rules delivered as files.
- **`root`, uid 0 and gid 0 are refused** by validation: no policy can create a second superuser or change the first.
- Only what is declared is compared and changed (`uid`, primary `group`, `shell`, `home`, `comment`). `groups` is **additive**: the user is added to the listed groups, other memberships are left alone. `system` and `create_home` matter only when the account is created; changing `home` later does not move the directory.
- `state: absent` runs `userdel` / `groupdel`: the home directory and the user's files stay where they are, nothing is deleted by inference.
- The primary group must exist before the user: declare it and use `depends_on`.
- Not on Windows.

## Kernel parameters

```yaml
- id: forwarding
  sysctl: { key: net.ipv4.ip_forward, value: "1" }
```

The value is read and written directly in `/proc/sys` (no command is run) and, unless `persist: false`, also written to `/etc/sysctl.d/90-delbert-<key>.conf` so it survives a reboot. Values compare with runs of blanks as one. An unknown key fails the resource. When the resource leaves the policy the boot file is removed (unless `keep_if_absent_in_policy: true`); the running value is left as it is until the next boot. Not on Windows.

## Scheduled jobs

```yaml
- id: nightly-backup
  cron:
    name: backup                      # the file /etc/cron.d/backup
    schedule: "30 2 * * 1-5"          # five fields, or @hourly @daily @weekly @monthly @yearly @reboot
    user: backup                      # the account it runs as (default root): system-wide or per user
    command: [/usr/local/bin/backup.sh, --target, /srv/backup]
    env: { MAILTO: ops@example.com }
```

A scheduled job is a way to run a program, so it follows the rules of the `command` resource ([ABSTRACT.md](ABSTRACT.md) §3):

- **Off by default, enabled only on the host.** The executable (`command[0]`, an absolute path) must be on the agent's local allow-list: `DELBERT_CRON_ALLOW=/usr/local/bin/backup.sh:/usr/bin/certbot` in `/etc/delbert/agent.env` (or `--cron-allow`). Without it every `cron` resource fails with a message that says so. No policy, variable or fact can change the list.
- **An argv, not a shell line.** Each argument is quoted when the cron line is written, and `%` is escaped, so pipes, redirections, `;`, `$(...)` are plain text for the program. Need a pipeline? Deliver a script with `copy` and schedule the script.
- `env` accepts only `MAILTO`, `MAILFROM`, `CRON_TZ`, `TZ`, `LANG`, `LC_ALL`, `RANDOM_DELAY` (not `SHELL` or `PATH`, which would choose what really runs).
- One job per resource, one file per job (`/etc/cron.d/<name>`, mode 0644, written crash-safely); the agent runs nothing itself. A file of that name that Delbert did not write is never replaced or removed. `state: absent` removes the job and needs no allow-list. A job that leaves the policy is removed too, after the next clean cycle, like a file (`keep_if_absent_in_policy: true` keeps it).
- Per-user crontabs (`crontab -e` spool) are not edited: a job for a user is a job in `/etc/cron.d` with `user:`. `/etc/cron.d` must exist (a cron daemon is installed). Not on Windows (Scheduled Tasks are a separate verb to design).

The allow-list is a guard against mistakes and against a job nobody on the host agreed to, not a sandbox: a policy can also deliver files, so trust in the Core's signing key remains the boundary.

## Downloads

```yaml
- id: exporter
  get_url:
    url: "https://downloads.example.com/node_exporter-1.9.0.tar.gz"
    dest: /opt/node_exporter.tar.gz
    sha256: 6f0b0e7a...   # 64 hexadecimal digits, mandatory
    mode: "0644"
```

The agent downloads the file itself (outbound HTTPS, the system's trust store, the proxy of its environment). The content is pinned: a destination that already has the hash is compliant **without any request**; a download is kept in memory, hashed, and written crash-safely only when the hash matches, so a wrong or tampered file changes nothing on the host. A local change is drift and is repaired from the source. `http://` is accepted (the hash protects the content, not its confidentiality); credentials in the URL are refused. Limit: 256 MiB. A download that leaves the policy is removed like any managed file. Prefer an artifact with `copy` when the Core can hold the file: it needs no route from the host to the Internet and survives the source disappearing.

## Certificates

```yaml
- id: watch-web
  tls_watch:
    paths: [/etc/letsencrypt/live/www.example.com/fullchain.pem]
    warn_before: 21d   # <n>d or <n>h, at most 400d; default 21d
```

`tls_watch` reads certificate files (PEM, the first certificate of the file, or DER) and sends their public fields (subject, names, issuer, serial, validity, SHA-256) to the Core's certificate inventory with every report ([CERTIFICATES.md](CERTIFICATES.md), mode C). It never changes or runs anything: certbot or another tool renews the certificate on its own timer, and Delbert only sees the result. The resource is **not compliant** (drift, not a failure) while a file is missing, unreadable, not valid yet, expired, or expires within `warn_before`; in apply mode the drift is reported as it is, nothing is applied. It cannot `notify` or be a handler. Paths may be Windows drive paths. At most 50 paths per resource.

```yaml
- id: web-cert
  certificate:
    issuer: letsencrypt                 # an ACME issuer of the tenant (Core: /v1/tenants/{t}/acme-issuers)
    domains: [www.example.com, example.com]   # the first one is the subject; no wildcards (HTTP-01)
    key_type: ecdsa-p256                # or ecdsa-p384
    http01: { webroot: /var/www/acme }  # or { port: 80 }: the agent answers itself while the order lasts
    # dns01: {}                         # instead of http01: TXT records through the issuer's DNS settings
    cert_path: /etc/ssl/delbert/web.crt # leaf + chain, 0644
    key_path: /etc/ssl/delbert/web.key  # PKCS#8 PEM, `mode` (default 0600)
    group: nginx
    mode: "0640"
    renew_before: 30d                   # default 30d
  notify: [reload-nginx]
```

`certificate` makes the key on the host and orders the certificate from the issuer's ACME CA itself (RFC 8555, [CERTIFICATES.md](CERTIFICATES.md) mode A): Delbert is not a CA and the key never leaves the host. The check reads only the two files and never contacts the CA: a new order is needed when a file is missing, the key does not match the certificate, the key type or the names differ, or the certificate expires within `renew_before`; otherwise only owner and mode are repaired. HTTP-01 is answered through `webroot` (token files under `<webroot>/.well-known/acme-challenge/`, removed afterwards) or by the agent on `port` (exactly one of them). With `dns01: {}` the agent publishes the `_acme-challenge` TXT records through the issuer's DNS settings instead: RFC 2136 dynamic update signed with TSIG to the zone's primary server (BIND, Knot, PowerDNS; the agent waits until that server serves them, and removes them afterwards), or an acme-dns server, to which the DNS administrator has delegated each `_acme-challenge` name by CNAME. DNS-01 needs no inbound port and is the only way to a wildcard (`*.example.com`). Exactly one of `http01` and `dns01`. The key is written before the certificate, both crash-safely.

The issuer is a delegation boundary: the tenant administrator lists the names its agents may request (`allowed_domains`, `*.example.com` covers every name below `example.com`). A resource whose issuer is missing or that asks for another name is warned about at save and **left out of the effective policy** with a conflict (with what depends on it); the agent checks the names again before ordering. The issuer reaches only the agents whose policy uses it, inside the signed policy; its EAB key is a tenant secret sealed to the agent. The issuer's DNS settings and their credentials (the TSIG key, the acme-dns registrations) go only to agents with a `dns01` certificate of that issuer, and an RFC 2136 certificate must stay inside the issuer's zone. A failed order fails the resource and is retried after 5 minutes, doubling up to 24 hours (the memo, like the ACME account key, is in the agent's state directory: losing it only means a new account and an earlier retry). The certificate is reported to the inventory like `tls_watch` (source `certificate`). Paths and file clashes are checked like `file` (two resources cannot own the same certificate or key file).

The Core keeps one inventory row per agent and path (`GET /v1/tenants/{t}/certificates`, the console's Certificates page), records a renewal (another certificate at the same path) as `certificate.renewed`, and raises `certificate.expiring` / `certificate.expired` once per threshold (`DELBERT_CERT_ALERT_DAYS`, default `30,14,7`) in the audit trail, which the SIEM export forwards. What an agent reports about its own files is informational: shown, never used for a decision.

## Mounts

```yaml
- id: share-dir
  file: { path: /srv/share, state: directory }
- id: share
  mount: { path: /srv/share, src: "nas.example.com:/export", fstype: nfs, opts: "ro,noexec" }
  depends_on: [share-dir]
```

| `state` | `/etc/fstab` | Mounted now |
|---------|--------------|-------------|
| `mounted` (default) | line present | yes |
| `present` | line present | left as it is |
| `unmounted` | line present | no |
| `absent` | line removed | no |

- One line of `/etc/fstab` is edited (replaced where it is, the rest byte for byte, written crash-safely); an existing line that says the same in another layout is left alone. Then `mount <path>` / `umount <path>` (argv, no shell) act on that line, so the file and the running system cannot disagree. What is mounted is read from `/proc/mounts`.
- Changed options are applied with `mount -o remount`. A different `src` or `fstype` on a mounted filesystem needs an unmount, which is never done by inference: declare `unmounted` for one version.
- A busy filesystem fails the resource and leaves `/etc/fstab` as it was. The mount point must exist (`file` + `depends_on`). `/` is refused; fields with blanks are refused.
- A mount that leaves the policy stays: use `state: absent`. Not on Windows.

## Commands

```yaml
- id: init-db                       # runs once: the marker does not exist yet
  command:
    argv: [/usr/local/bin/init-db, --schema, /etc/app/schema.sql]
    creates: /var/lib/app/.initialised
    user: app
    timeout_seconds: 300
- id: reload-app                    # a handler: runs when something that notifies it changed
  handler: true
  command:
    argv: [/usr/sbin/nginx, -s, reload]
    onlyif: [/usr/sbin/nginx, -t]   # only if the configuration is valid
    user: root
    timeout_seconds: 30
```

The only verb that runs a program chosen by the policy ([ABSTRACT.md](ABSTRACT.md) §3). Every rule is enforced by the agent:

- **Off by default, enabled only on the host.** Every executable, guards included, must be on the agent's local allow-list: `DELBERT_COMMAND_ALLOW=/usr/local/bin/init-db:/usr/sbin/nginx` in `/etc/delbert/agent.env` (or `--command-allow`). An entry can pin the content: `/usr/local/bin/init-db@<sha256>`. Without the list every `command` fails, in check mode too, with a message that says so. No policy, variable or fact can change it.
- **No shell.** `argv` goes to the program as it is: no expansion, pipes or redirections. Deliver a script with `copy` (pinned artifact) and allow the script.
- **A guard is mandatory** (validation refuses a command without one): `creates` (run while the path does not exist), `onlyif` (run if this argv exits 0), `unless` (run if it exits non-zero). All the declared guards must agree. Guards run at every check, as the same user: they must not change anything.
- **It must converge.** After a successful run the guard is asked again and must say "no need": otherwise the resource fails (`not converged`). The exception is a command on a **handler**: it is an action that runs when notified and its guard is only a precondition.
- **Declared user, mandatory timeout, closed environment.** `user` is required (`root` included; another account is looked up in `/etc/passwd`, its supplementary groups are not applied). At `timeout_seconds` (1 to 3600) the program is killed, with every process it started (its process group), and the resource fails. It sees only `PATH`, `HOME`, `USER`, `LOGNAME`, `LC_ALL=C` and the policy's `env` (`LD_*` refused); the working directory is `cwd` or `/`.
- **What is recorded.** A run is a `resource.changed` audit event (a failure: `resource.failed`) with the program (never its arguments), the guard's reason, the exit code and the first 200 characters of its output and of its error output. **Secrets are masked first:** every value of the policy's `spec.secrets` found in the output is replaced by `***` before anything is cut, logged or sent. Masking knows only those values: a program that prints a secret it got elsewhere (its own configuration, a vault) is not recognised, so do not point `command` at programs that print credentials.
- Not on Windows. A sandbox `--root` never runs anything.

As for `cron`, the allow-list is a guard, not a sandbox: a policy can also deliver files. An allowed interpreter (`/bin/sh`, `python3`) allows everything: list programs and scripts, not interpreters, and pin scripts with their hash.

## Facts

What the agent knows about its own host, read from files (no command is run). Available in templates and `when` as `facts.*`.

| Fact | Content |
|------|---------|
| `os_family` | `debian`, `rhel`, `suse`, `arch`, `alpine`, `linux`, `windows` (from `ID` / `ID_LIKE` of `/etc/os-release`) |
| `distribution` | `ID` of `/etc/os-release` (`ubuntu`, `rocky`); `os_id` is the same value under the name of the first version |
| `os_version` | `VERSION_ID`; also `os_version_id` |
| `kernel` | kernel release |
| `hostname`, `domain` | short host name; domain of an FQDN hostname, else the kernel's NIS domain |
| `ips` | addresses of the host, without loopback, link-local and container interfaces (`docker*`, `veth*`, `cni*`, `br-*`, ...) |
| `machine_id` | `/etc/machine-id` (**local**) |
| `custom.<file>.<key>` | documents in `DELBERT_FACTS_DIR` (default `/etc/delbert/facts.d`): `*.yaml`, `*.yml`, `*.json` up to 64 KiB, the file name without extension is the key (**local**) |

**Two sets.** The first seven (the *shared subset*) are reported to the Core every `DELBERT_FACTS_INTERVAL_SECS` (default 900, minimum 60) and immediately when they change, with the compliance report. The Core keeps only that subset, overwritten at each report, with no history and no audit events, and removes it with the agent (`GET /v1/tenants/{t}/agents` returns it as `facts` and `facts_at`). The **local** facts never leave the host: policies can use them in `when` and templates, the Core cannot. Delbert is not a CMDB.

**Trust.** The shared subset is what the agent says about itself: informational, never used for authorization, scoping or conflict resolution. In the console and in `GET .../render` the shared facts are the reported ones; the local ones are placeholders.

**`when` and conflicts.** The Core does not see the host. Two resources that name the same thing and **both** have a `when` (different ones) are kept, and the compilation reports "both kept"; if both hold on one host the agent fails both and applies neither. If only one has a `when` the usual conflict rules apply.

## Variables

`vars` in a template come from layers, resolved by the **Core per agent** and delivered in the signed effective policy, so what an agent renders depends only on verified data. From lowest to highest precedence:

1. the policy's own `spec.vars` (the author's defaults; policies that disagree are a conflict as before);
2. **shared** (global) variables, managed by the platform (`globals:write`);
3. **tenant** variables;
4. **group** variables, for the groups the agent belongs to (several groups apply in alphabetical order, the last wins and the disagreement is reported as a conflict);
5. **agent** (host) variables;
6. the template resource's own `vars` (an explicit value written into the resource).

A variable can be a **constant** (`locked`): nothing below its layer can change it: lower layers are ignored (and reported when their value differs), the policy's default is overridden, the resource's own value for that name is removed. Setting a variable that a higher layer locked is refused (409). Names are `[A-Za-z_][A-Za-z0-9_]*` (usable as `vars.name`); values are JSON (at most 16 KiB). Variables are **not a secret store**: values are readable by whoever can read variables and the audit trail keeps only their SHA-256; use `spec.secrets` for anything sensitive.

Predictability: `GET /v1/tenants/{t}/agents/{a}/variables` returns each variable as the agent receives it, with the layer it comes from and the layers it hides; `GET .../render` renders every template resource of the agent's effective policy exactly as the agent will, with secrets masked (`********`) and host facts as placeholders, and reports undefined variables as errors per template. Changing any layer changes the effective policy, so the agent's version moves and agents are told to pull.

Not covered yet: variable changes do not go through the four-eyes approval of a tenant (they are authenticated, authorized and audited).

## Containers

The `container` verb manages a Podman or Docker container through the engine's command line (an argv, no shell). Podman is used if present, else Docker (`engine:` chooses). Linux hosts.

```yaml
spec:
  secrets: [db]                       # secrets mounted into containers must be listed here
  resources:
    - id: app
      container:
        name: app
        image: registry.example.com/app@sha256:...   # fully qualified, a digest is recommended
        state: running                # running (default) | stopped | absent
        ports: ["8080:80", "127.0.0.1:9090:90/tcp"]
        volumes: ["/srv/app:/data:ro"]
        env: { MODE: prod }           # literal
        env_from: [LOG_LEVEL]         # policy variables (shared/tenant/group/agent layers) by name
        secret_from:                  # secrets as read-only files, never as environment variables
          - { secret: db, path: /run/secrets/db, mode: "0400" }
        restart: unless-stopped       # no | on-failure | always | unless-stopped
        command: [serve, --port, "80"]
```

- **Configuration from Delbert, not from the deployment:** `env_from` takes variables from the layered `vars` ([Variables](#variables)); a name that is not defined fails the resource. `secret_from` writes each secret to `/run/delbert/secrets/<container>/<secret>` (tmpfs, mode `mode`, default `0400`) and bind-mounts it read-only (`:ro,Z`, the `Z` is the private SELinux label Podman needs on Fedora/RHEL). Secrets never appear in a command line, in `inspect` or in a hash. A container that runs as a non-root user needs a readable `mode` (e.g. `0444`: the file is in a `0700` directory of the host).
- **Recreation:** a running container cannot be edited. The agent labels what it creates with `io.bytehawks.delbert.hash`, an HMAC (key derived from the agent's identity) of image, ports, volumes, environment, secrets, restart policy and command, and **recreates** the container (`rm -f`, `run`) when it differs: a changed variable or a rotated secret does this. A secret file that went missing (`/run` is cleared by a reboot) or differs also recreates it, because a file replaced under a running container is a new inode that the bind mount does not follow. The image is pulled only when the container is created, so use a digest.
- **Safety:** nothing privileged can be declared (no `--privileged`, capabilities, devices, host network or pid). A container that exists with the same name but without the `io.bytehawks.delbert.managed` label is never touched: the resource fails. `state: absent` removes the container and its secret files. Container names are the resource key: two resources for one name conflict.
- Not covered yet: networks, volumes as objects (`container_volume`, `container_network`), registry credentials, healthchecks, user namespaces, Windows. **Podman 5.7 rootless is verified with a real container; Docker only through the same command line, not run.**

## Secrets and artifacts in policies

- `spec.secrets: [name, ...]` asks for tenant secrets; templates read them as `{{ secrets.name }}` (undefined names are errors). Secret values never appear in YAML.
- `copy` with `content_secret: <name>` writes a tenant secret as a file, with no template: the secret is delivered without listing it in `spec.secrets`, the diff only says "content differs". For a `tls` secret `content_secret_field` picks `fullchain` (the leaf and the intermediates), `cert` (the leaf), `chain` (the intermediates) or `key`; without it the whole value is written as stored. Exactly one of `src`, `content`, `content_secret`. Give a key file a strict `mode` (`0600`).
- `artifact://<name>` in `copy.src` and `template.src` refers to an artifact uploaded through the API: the tenant's own, or else a **shared (global)** one of the platform (a tenant overrides a shared artifact by uploading one with the same name). On the agent it is pinned by the SHA-256 in the signed policy. Local YAML runs (`check`/`apply`) still read artifacts from a directory and skip the pin.

## Backend selection

- Package manager, init system and container engine are detected as facts at runtime; a policy declares intent (`package`, `service`, `container`), not the tool.
- A verb unsupported on the host's platform makes that resource `unsupported` in the compliance report; it does not abort the rest of the policy.

## Check/apply contract

Every verb implements:

1. `check()` → compliant | drifted(diff) | unsupported | error, **no side effects**;
2. `apply()` → executed only when drifted;
3. a diff for the audit trail (secrets masked via `sensitive: true` fields).

## Windows (phase 2)

The baseline paradigm is implemented as a preview ([WINDOWS.md](WINDOWS.md)): **copy, insert into file, restart service**, with the same verb names (`file`, `copy`, `template`, `line_in_file`, `service`).

- **Paths:** a path is absolute when it starts with `/` or with a drive (`C:/app/app.conf`, `C:\app\app.conf`); `..` is refused with either separator. A drive path fails on a non-Windows agent, so scope such resources with `when: "facts.os_family == 'windows'"`.
- **Attributes:** `owner`, `group` and `mode` fail on Windows (they are not ignored); files inherit the ACL of their directory.
- **Services:** `started`, `stopped`, `restarted`, `enabled` map to the Service Control Manager; `reloaded` fails.
- **Not on Windows yet:** `package`, `container`, remediation (`verify` / `on_failure`).

Still to study before design:

- permissions: POSIX `mode`/`owner` vs ACLs (new `acl` parameters rather than overloading `mode`);
- Service Control Manager semantics (start type, recovery, dependencies);
- registry as a new verb (`registry`), including 32/64-bit views;
- package sources (MSI, winget, Chocolatey) and signature verification;
- line endings, encodings (BOM, UTF-16), path syntax and locked files;
- reboots (pending-reboot detection, policy-controlled);
- execution context: LocalSystem vs user, UAC, PowerShell execution policy for `command`;
- Windows Update and GPO/Intune coexistence (avoid fighting other managers).
