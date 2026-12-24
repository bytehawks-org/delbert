# Delbert - The lab: a complete test stack

An Ansible playbook that installs a Core, a branch-office proxy and two agents running nginx and MySQL, from the Linux packages, as on real machines. It takes a few minutes after the build. For the ten-minute container trial see [quickstart.md](quickstart.md). **Test use only:** no MFA, plain-HTTP web UI, generated passwords on your workstation.

```mermaid
flowchart LR
  W[Your workstation<br/>Ansible, browser] -->|SSH| core01 & proxy01 & web01 & db01
  subgraph core01[core01 - Debian 13]
    C[Core] --- P[(PostgreSQL 17)]
    C --- N[NATS]
    U[web UI]
  end
  subgraph proxy01[proxy01 - Debian 13]
    X[proxy] --- S[site NATS]
  end
  web01[web01 - Debian 13<br/>agent + nginx] -->|direct| core01
  db01[db01 - Ubuntu 24.04<br/>agent + MySQL 8] -->|only the proxy| proxy01
  proxy01 --> core01
```

| Machine | Group | Reaches the Core | Policies |
|---------|-------|------------------|----------|
| `web01` | `web` | directly | `baseline`, `nginx` |
| `db01` | `db` | through the proxy `branch-a` | `baseline`, `mysql` |

Both paths are there on purpose; `delbert_via_proxy` in the inventory changes them.

## 1. Workstation

Linux, or Windows with WSL. You need `git`, an SSH client, Podman or Docker, and Ansible (`pipx install ansible-core`; no collections). Work inside the Linux file system in WSL (`~/`, not `/mnt/c`): Ansible ignores `ansible.cfg` in a world-writable directory and SSH refuses such a key.

## 2. Build

```sh
git clone https://github.com/bytehawks-org/delbert.git && cd delbert
deploy/lab/build.sh          # packages and web UI into dist/; about 6 minutes on 4 CPUs the first time
```

With a published release, put its `.deb` files and `delbert-web-<version>.tar.gz` in `dist/` instead and set `delbert_version`.

## 3a. Machines as containers

Four systemd containers on the workstation. They are **privileged**: use a workstation or a throw-away VM.

```sh
cd deploy/lab/containers
mkdir -p ssh && ssh-keygen -q -t ed25519 -N '' -f ssh/id_lab
docker compose up -d --build          # Podman: sudo podman compose up -d --build
cd ..
ansible-playbook -i inventory.containers.yml site.yml
```

Only 127.0.0.1 is published: 8443 (Core), 3000 (web UI), 8080 (nginx of `web01`), 2210-2232 (SSH). The network is 192.168.99.0/24.

## 3b. Virtual or physical machines

Four machines with systemd: Debian 13 for `core01` and `proxy01`, Debian 13 or Ubuntu 24.04 for the agents (on Debian the policy installs MariaDB). 2 GB of RAM for `core01`, 1 GB for the others is a starting point. Each needs Python 3, SSH with your key, an account with `sudo`, NTP and access to the distribution's repositories.

```sh
cd deploy/lab
cp inventory.example.yml inventory.yml         # addresses and user
ansible all -m ping
ansible-playbook site.yml                      # add -K if sudo asks for a password
```

Between the machines: TCP 8443 and 4222 to `core01` (from `web01`, `proxy01`) and to `proxy01` (from `db01`).

## 4. What the playbook does

| Stage | File | Result |
|-------|------|--------|
| 0 | [00-machines.yml](../deploy/lab/playbooks/00-machines.yml) | checks OS, systemd and clocks; names in `/etc/hosts` |
| 1 | [10-core.yml](../deploy/lab/playbooks/10-core.yml) | PostgreSQL roles, CA and keys, NATS with its own copy of three files, Core, web UI |
| 2 | [20-proxy.yml](../deploy/lab/playbooks/20-proxy.yml) | site created through the API, proxy enrolled, site NATS |
| 3 | [30-content.yml](../deploy/lab/playbooks/30-content.yml) | tenant `lab`, one secret, one variable, four artifacts, three policies |
| 4 | [40-agents.yml](../deploy/lab/playbooks/40-agents.yml) | package, local settings, enrollment with a key bound to the name |
| 5 | [50-verify.yml](../deploy/lab/playbooks/50-verify.yml) | agents compliant, audit chain intact, services answer, damage repaired |

It can run again at any time: a second run changes nothing. A stage runs alone with `ansible-playbook -i <inventory> playbooks/<file>`. The steps by hand are in [INSTALL-LINUX.md](INSTALL-LINUX.md).

### Settings

In [group_vars/all.yml](../deploy/lab/group_vars/all.yml), or with `-e`:

| Variable | Default | Meaning |
|----------|---------|---------|
| `delbert_version` | `0.1.0` | version of the files in `dist/` |
| `lab_domain` | `lab.example.com` | suffix of `core.` and `proxy.`, written in the certificates: choose it before the first run |
| `lab_web_enabled` | `true` | the web UI |
| `lab_agent_interval` | `30` | seconds between two checks (production: 300) |
| `lab_mfa_required` | `none` | the playbook logs in as `admin` and cannot answer a second factor |

Passwords are generated in `deploy/lab/credentials/` (git-ignored). Keep it: without it the playbook cannot log in again.

## 5. Look around

On the workstation, `/etc/hosts` (Windows browser: `C:\Windows\System32\drivers\etc\hosts`): `127.0.0.1 core.lab.example.com`, or the address of `core01` for real machines.

| What | Where |
|------|-------|
| Web UI | <http://core.lab.example.com:3000>, user `admin`, password in `credentials/admin` |
| Swagger UI | <https://core.lab.example.com:8443/swagger-ui/> (certificate of the lab's CA) |
| nginx | <http://127.0.0.1:8080> or `http://<web01>/` |

For the exercises, in `deploy/lab`:

```sh
API=https://core.lab.example.com:8443; C="curl -sS --cacert credentials/ca.pem"
TOKEN=$($C -X POST $API/v1/auth/login -H 'content-type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"$(cat credentials/admin)\"}" | jq -r .token)
auth() { $C -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' "$@"; }
auth $API/v1/tenants/lab/agents | jq -c '.[] | {name, groups, proxy, compliant, reported_version}'
```

## 6. Exercises

**Drift.** On `web01`: `echo tampered > /srv/lab/index.html`. Within 30 seconds the page is back; the audit trail has `agent.resource.changed`.

**A secret, through the proxy.** The new password reaches `db01` encrypted for that agent; the policy rewrites the SQL file and runs the allowed script:

```sh
auth -X PUT $API/v1/tenants/lab/secrets/shop_db_password -d '{"value":"another-Passw0rd"}'
# on db01, a few seconds later:
MYSQL_PWD=another-Passw0rd mysql -h 127.0.0.1 -u shop shop -e 'SELECT * FROM products'
```

(To keep the playbook's last check valid, write the same value in `credentials/shop_db`.)

**A bad change that undoes itself.** Upload a broken nginx template:

```sh
sed 's/server_name _;/server_name _; not_a_directive on;/' content/artifacts/nginx-site.conf.j2 > /tmp/bad.j2
$C -X PUT $API/v1/tenants/lab/artifacts/nginx-site.conf.j2 -H "authorization: Bearer $TOKEN" \
   -H 'content-type: application/octet-stream' --data-binary @/tmp/bad.j2
```

nginx refuses to restart; the agent re-applies the last good version, nginx answers again, and the Core shows the agent as inconsistent (`remediation.state: rolled_back`). Upload the original file to finish: a newer version lifts the quarantine ([REMEDIATION.md](REMEDIATION.md)).

**The branch without the Core.** `systemctl stop delbert-core` on `core01`, then damage `/etc/motd` on `db01`: it is repaired from the cached policy. Start the Core again and the reports arrive ([PROXY.md](PROXY.md)). Not run in this lab; the same scenario was run in containers ([TESTING.md](TESTING.md)).

**A policy of yours.** Copy [content/policies/baseline.yaml](../deploy/lab/content/policies/baseline.yaml), change it, add its name to `policies` in `30-content.yml`, run that stage. Format: [POLICY.md](POLICY.md).

## 7. When something fails

| Look at | Command |
|---------|---------|
| Core, web UI, NATS | on `core01`: `journalctl -u delbert-core -u delbert-web -u nats-server -n 50` |
| Proxy | on `proxy01`: `journalctl -u delbert-proxy -u nats-server -n 50` |
| Agent | on the host: `journalctl -u delbert-agent -n 50` |

- "Could not find ... dist/...": run the build (step 2), or set `delbert_version`.
- "admin has MFA enabled": disable it in the profile; the lab logs in with the password only.
- Login refused: `credentials/` does not belong to this stack. Start over.
- `db01` stays not compliant for a while: it is installing MySQL.
- The first enrollment of an agent was cut half way: delete `/var/lib/delbert/identity` on the host and the agent in the UI, run stage 4 again.

## 8. Start over

```sh
cd deploy/lab/containers && docker compose down -v && cd ..
rm -rf credentials
```

Virtual machines: go back to a snapshot. There is no uninstall playbook.

## What was run

On 2026-12-24, with Docker 29 and `ansible-core` on amd64: the container machines (Debian 13, Ubuntu 24.04, both with their own systemd) from scratch with the packages of the build container, a second run with no changes, and the drift, secret and rollback exercises. The same playbook on four virtual machines (QEMU: Debian 13 with kernel 6.12, Ubuntu 24.04 with 6.8, an ordinary account with `sudo`). After a reboot the Core answered and `web01` still repaired its page. **Not run:** the checks of `db01` and of the proxy after a reboot, physical machines, Podman, arm64, WSL, MariaDB on Debian, and the engine wrapper of `build.sh` (the image and the build inside it were run by hand).
