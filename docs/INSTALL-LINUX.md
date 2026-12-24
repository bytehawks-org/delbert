# Delbert - Installation on virtual or physical Linux machines

Step by step with the `.deb` / `.rpm` packages and systemd, no containers at run time. The playbook in [LAB.md](LAB.md) automates the same steps. Reference: [install.md](install.md). Containers and Kubernetes: [INSTALL-CONTAINERS.md](INSTALL-CONTAINERS.md).

| Machine | Runs | Listens on | Starting size |
|---------|------|------------|---------------|
| control plane | Core, NATS, PostgreSQL 17, web UI | 8443, 4222, (443 for the UI) | 2 CPU, 4 GB RAM, 40 GB disk |
| proxy, one per branch (optional) | `delbert-proxy`, NATS | 8443, 4222 | 1 CPU, 1 GB RAM, 10 GB disk |
| managed host | `delbert-agent` | nothing | negligible |

Sizes are starting points, not measurements. **Recommended for the control plane and the proxy: Debian 13**, which ships PostgreSQL 17, `nats-server` 2.10 and Node.js 20. On Ubuntu 24.04 and on RHEL-like systems take PostgreSQL 17 (and, for the UI, Node.js) from their vendors.

```mermaid
flowchart LR
  subgraph HQ[Headquarters]
    C[Core :8443] --> P[(PostgreSQL)]
    C --> N[NATS :4222]
  end
  A1[Agent] -->|8443, 4222| HQ
  subgraph Branch
    X[Proxy :8443] --- M[site NATS :4222]
    A2[Agent] -->|8443, 4222| X
  end
  X -->|8443, 4222| HQ
```

## 0. Prerequisites

1. **DNS names** that resolve everywhere: `delbert.example.com` (control plane), `proxy.example.com` (branch). Certificates contain names, never IP addresses, so every URL below uses a name, also for services on the same machine.
2. **Firewall** as in the drawing. Agents of a branch need only the proxy.
3. **NTP** on every machine.
4. **Packages.** No release is published yet: build them on a workstation with `deploy/lab/build.sh` (needs only Podman or Docker) and copy `dist/` to the machines.

Commands run as root.

## 1. Database and message bus

```sh
apt update && apt install -y postgresql nats-server git
```

Create the roles and the database (`runuser -u postgres psql`). The owner runs the migrations; the runtime role cannot rewrite the audit trail:

```sql
CREATE ROLE delbert LOGIN CREATEROLE PASSWORD '<owner password>';
CREATE DATABASE delbert OWNER delbert;
CREATE ROLE delbert_app NOLOGIN;
CREATE ROLE delbert_rt LOGIN PASSWORD '<runtime password>' IN ROLE delbert_app;
```

Use passwords of letters and digits: they go into a URL. `CREATEROLE` is needed by the first start only and removed in step 3.

## 2. Keys and NATS

```sh
dpkg -i delbert-tools_0.1.0_amd64.deb delbert-core_0.1.0_amd64.deb
delbert-pki --dir /etc/delbert/keys bootstrap --core-dns delbert.example.com --nats-dns delbert.example.com
chgrp delbert /etc/delbert/keys/*.key /etc/delbert/keys/nats-issuer.seed
chmod 0640    /etc/delbert/keys/*.key /etc/delbert/keys/nats-issuer.seed
install -m 0644 /etc/delbert/keys/ca.pem /etc/delbert/ca.pem      # public: the file agents need
```

Copy `/etc/delbert/keys` to an offline, encrypted place **now**: [what each file is worth](install.md#keys).

NATS runs as its own user and gets a copy of its three files only. Do not add it to the group `delbert`: that group reads the CA key.

```sh
install -d -m 0750 -o root -g nats /etc/nats /etc/nats/certs
install -d -m 0750 -o nats -g nats /var/lib/nats
install -m 0640 -o root -g nats /etc/delbert/keys/ca.pem /etc/delbert/keys/nats.pem /etc/delbert/keys/nats.key /etc/nats/certs/
install -m 0640 -o root -g nats /usr/share/doc/delbert-core/nats.conf.example /etc/nats-server.conf
editor /etc/nats-server.conf      # the two CHANGE values: a new password, and the content of /etc/delbert/keys/nats-issuer.pub
nats-server -c /etc/nats-server.conf -t
systemctl enable nats-server && systemctl restart nats-server
```

(`nats-server` of other packages may read another file: `systemctl cat nats-server`.)

## 3. The Core

`/etc/delbert/core.toml`: replace every `delbert.example.com` with your name. `/etc/delbert/core.env`: the two database URLs, the NATS password of step 2 and, for this first start, `DELBERT_BOOTSTRAP_ADMIN_PASSWORD` (12 characters or more).

```sh
editor /etc/delbert/core.toml /etc/delbert/core.env
(set -a; . /etc/delbert/core.env; runuser -u delbert -- delbert-core --config /etc/delbert/core.toml --check-config)
systemctl enable --now delbert-core
curl --cacert /etc/delbert/ca.pem https://delbert.example.com:8443/healthz      # {"status":"ok"}
```

After the first successful start:

```sh
runuser -u postgres -- psql -c 'ALTER ROLE delbert NOCREATEROLE'
sed -i 's/^DELBERT_BOOTSTRAP_ADMIN_PASSWORD=.*/DELBERT_BOOTSTRAP_ADMIN_PASSWORD=/' /etc/delbert/core.env
```

## 4. The web UI without containers

Node.js 20.9 or later runs it (the project builds and tests with 22; Debian 13's 20.19 was run in the lab).

```sh
apt install -y nodejs
install -d /opt/delbert-web && tar -xzf delbert-web-0.1.0.tar.gz -C /opt/delbert-web
install -m 0600 deploy/systemd/web.env.example /etc/delbert/web.env
editor /etc/delbert/web.env                      # names, and a session secret (the file says how)
install -m 0644 deploy/systemd/delbert-web.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now delbert-web
curl -I http://127.0.0.1:3000/login              # 200
```

**Upgrade:** `systemctl stop delbert-web`, empty `/opt/delbert-web`, unpack the new archive, `systemctl start delbert-web`. A running server does not survive the replacement of its files.

Publish it with a TLS reverse proxy ([example](INSTALL-CONTAINERS.md#a3-publish-the-web-ui)). Log in as `admin`, **change the password, enable MFA**, then work through the [hardening checklist](install.md#the-cores-settings-and-first-start).

## 5. Agents

Create a tenant and an enrollment key ([how](INSTALL-CONTAINERS.md#first-agent)), then on the host:

```sh
read -rs DELBERT_ENROLL_PSK && export DELBERT_ENROLL_PSK      # not in the shell history
sh packaging/install-agent.sh --package delbert-agent_0.1.0_amd64.deb \
   --core-url https://delbert.example.com:8443 --ca-file ca.pem --agent-id web-01
journalctl -u delbert-agent -f                                # "applied policy v1 (... compliant: true)"
```

Instead of copying `ca.pem`: `--ca-sha256 <fingerprint>` (from `delbert-pki --dir /etc/delbert/keys fingerprint`). For a host behind a proxy the URL is `https://proxy.example.com:8443`. RPM hosts: the `.rpm` file, same options.

Local settings, `/etc/delbert/agent.env`: `DELBERT_INTERVAL_SECS` (300), and the allow-lists `DELBERT_COMMAND_ALLOW` and `DELBERT_CRON_ALLOW`, empty by default ([POLICY.md](POLICY.md)). `systemctl restart delbert-agent` after a change.

### Policies that write under /home

The packaged unit makes `/home` and `/root` read-only for the agent. Policies with `create_home: true` or with files in home directories fail until the host allows it (the setting follows from the error seen; the drop-in itself has not been run):

```sh
systemctl edit delbert-agent        # add:  [Service]  and, on the next line,  ProtectHome=false
systemctl restart delbert-agent
```

## 6. The proxy

On the control plane, as `admin`, create the site (UI: Proxies, or `POST /v1/proxies` with `{"name":"branch-a","dns_names":["proxy.example.com"]}`). The key is shown once and lasts 24 hours. Then on the proxy machine:

```sh
apt install -y nats-server
dpkg -i delbert-proxy_0.1.0_amd64.deb
install -m 0644 ca.pem /etc/delbert/ca.pem
read -rs DELBERT_ENROLL_PSK && export DELBERT_ENROLL_PSK
runuser -u delbert-proxy -- delbert-proxy enroll --core-url https://delbert.example.com:8443 --ca-file /etc/delbert/ca.pem --site branch-a
```

The site's NATS uses the certificate of the proxy, which renews it by itself and restarts. This drop-in hands every new certificate to NATS:

```sh
install -d -m 0750 -o root -g nats /etc/nats
install -m 0755 deploy/systemd/site-nats-certs.sh /usr/local/sbin/delbert-site-nats-certs
install -D -m 0644 deploy/systemd/delbert-proxy-nats-certs.conf /etc/systemd/system/delbert-proxy.service.d/nats-certs.conf
systemctl daemon-reload && delbert-site-nats-certs
```

`/etc/nats-server.conf` (0640 `root:nats`): start from [deploy/dev/nats-site.conf](../deploy/dev/nats-site.conf), with the certificate paths `/etc/nats/certs/{cert,key,ca}.pem`, `http: "127.0.0.1:8222"`, a new password, and as issuer the content of `/var/lib/delbert-proxy/identity/local-issuer.pub`, both in double quotes. Then:

```sh
nats-server -c /etc/nats-server.conf -t
editor /etc/delbert/proxy.env                  # the two NATS URLs (tls://proxy.example.com:4222) and the same password
systemctl enable nats-server delbert-proxy
systemctl restart nats-server && systemctl restart delbert-proxy
journalctl -u delbert-proxy -n 20
```

The Proxies page shows the site as enrolled and recently seen.

## 7. Final check

| Check | Expected |
|-------|----------|
| `systemctl is-active postgresql nats-server delbert-core delbert-web` | `active` four times |
| Core log | `nats: agent:<tenant>/<name> authorized` for each agent, `proxy:<site>` for each proxy |
| Agents page | compliant, `reported` equal to `effective` version |
| `GET /v1/audit/verify` | `first_bad` and `first_bad_anchor` are `null` |
| `ls -l /etc/delbert/keys/ca.key` | `-rw-r----- root delbert` |
| Backup | keys offline, `pg_dump` scheduled ([install.md](install.md#backup-and-restore)) |

The certificates of the Core and of NATS last 365 days and are **not** renewed automatically (agents and proxies are): put the date in your calendar. Procedure: [ROTATION.md](ROTATION.md#server-certificates-of-the-core-and-of-nats).

## Troubleshooting

| Symptom | Cause |
|---------|-------|
| Core stops at "permission denied to create role" | the schema owner has no `CREATEROLE` (step 1) |
| Certificate name mismatch towards NATS or the Core | a URL with an IP address or a name that was not given to `bootstrap` |
| NATS does not start | it cannot read `/etc/nats/certs`, or `/var/lib/nats` is missing |
| Every agent refused by NATS | wrong issuer in `/etc/nats-server.conf`, or different passwords in it and in `core.env` / `proxy.env` |
| Agent does not enroll | key used or expired, name different from the one bound to the key, clock off |
| `command` refused on a host | its program is not in `DELBERT_COMMAND_ALLOW` |

More: [install.md](install.md#troubleshooting).
