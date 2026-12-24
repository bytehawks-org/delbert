# Delbert - Installation on containers and Kubernetes

Step by step, from nothing to a first compliant agent. Reference (keys, backup, upgrades, limits): [install.md](install.md). Virtual or physical machines: [INSTALL-LINUX.md](INSTALL-LINUX.md).

| | Path A: one host | Path B: Kubernetes / K3s |
|---|---|---|
| For | staging, small sites | production |
| Needs | Podman 4+ or Docker with compose, 2 CPU, 2 GB RAM, 20 GB disk | Kubernetes 1.31+, Helm 3, a default StorageClass, LoadBalancer Services |
| Keys | created by the first start, in a volume | created by you, loaded as a Secret |

CPU, memory and disk are starting points, not measurements.

```mermaid
flowchart LR
  B[Browser] -->|HTTPS| R[Reverse proxy or ingress] --> W[web UI :3000]
  W -->|HTTPS, Delbert CA| C[Core :8443]
  A[Agents] -->|HTTPS| C
  A -->|mTLS :4222| N[NATS]
  C --> N
  C --> P[(PostgreSQL 17)]
```

## Before you start (both paths)

1. **DNS.** One name for the Core and one for NATS (path A uses a single name for both). Agents, users and the certificates use these names; a certificate never contains an IP address. Here: `delbert.example.com`, `nats.example.com`, `ui.example.com`.
2. **Firewall.** From agents and users to the control plane: TCP 8443 (Core) and 4222 (NATS). Nothing towards the agents.
3. **No TLS termination in front of the Core API or NATS.** Agents verify the Delbert CA end to end. Only the web UI goes behind a reverse proxy or an ingress.
4. **Clocks.** NTP everywhere: certificates, policies and proofs are time-bound.
5. **Images.** No release is published yet, so build them (the first build takes several minutes):

```sh
git clone https://github.com/bytehawks-org/delbert.git && cd delbert
for t in core tools web agent proxy; do podman build --target $t -t localhost/delbert-$t:0.1.0 . ; done
```

## Path A: one host with Podman or Docker

### A1. Install

```sh
cd deploy/container
./install.sh --host delbert.example.com --registry localhost --version 0.1.0 --no-pull
# with a published release instead: ./install.sh --host delbert.example.com --version <version>
```

It writes `.env` (random passwords, mode 0600), creates the keys in the volume `delbert_keys`, starts PostgreSQL, NATS, the Core and the web UI, and prints the first password of `admin` and the fingerprint of the CA. `ca.pem` appears next to the script.

### A2. Check

```sh
podman compose ps                                              # postgres, nats and core healthy or running
curl --cacert ca.pem https://delbert.example.com:8443/healthz  # {"status":"ok"}
```

### A3. Publish the web UI

It listens on `127.0.0.1:3000` in plain HTTP. Put a TLS reverse proxy in front of it, for example nginx on the same host (example, not run by the project):

```nginx
server {
    listen 443 ssl;
    server_name ui.example.com;
    ssl_certificate     /etc/ssl/ui.example.com.pem;
    ssl_certificate_key /etc/ssl/ui.example.com.key;
    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_buffering off;            # live updates are a stream
    }
}
```

Set `DELBERT_WEB_URL=https://ui.example.com` in `.env` and run `./install.sh` again. For a trial without TLS: `WEB_INSECURE_COOKIES=true` and `DELBERT_WEB_BIND=0.0.0.0`.

### A4. Secure and start at boot

1. Log in as `admin`, change the password, enable MFA (required for administrators by default).
2. Empty `DELBERT_BOOTSTRAP_ADMIN_PASSWORD` in `.env`, run `./install.sh` again.
3. Back up the keys offline now: [install.md](install.md#backup-and-restore).
4. Podman: `systemctl enable podman-restart` (rootless: `systemctl --user enable podman-restart` and `loginctl enable-linger`). Docker restarts the containers by itself.

Continue with [First agent](#first-agent).

## Path B: Kubernetes / K3s

### B1. Images the cluster can pull

Push them to your registry (`podman tag` / `podman push`), or, on a single-node K3s:

```sh
podman save --multi-image-archive localhost/delbert-core:0.1.0 localhost/delbert-web:0.1.0 | sudo k3s ctr images import -
```

### B2. Keys, on an administration machine

```sh
mkdir -p keys
podman run --rm -v "$PWD/keys":/keys:Z --user 0 localhost/delbert-tools:0.1.0 \
  delbert-pki --dir /keys bootstrap \
    --core-dns delbert.example.com --core-dns delbert-core \
    --nats-dns nats.example.com    --nats-dns delbert-nats
```

`delbert-core` and `delbert-nats` are the in-cluster names for a release called `delbert`; with another release name change them too. Keep an offline copy of `keys/`.

### B3. Namespace and Secret

```sh
kubectl create namespace delbert
kubectl -n delbert create secret generic delbert-pki --from-file=keys/
```

The Secret holds the CA key: enable encryption at rest (K3s: `--secrets-encryption`) and restrict who can read Secrets in the namespace.

### B4. Values

```yaml
# values-site.yaml
image: { registry: localhost, tag: "0.1.0" }     # or registry.example.com/delbert
core:
  publicUrl: https://delbert.example.com:8443
nats:
  publicUrl: tls://nats.example.com:4222
web:
  publicUrl: https://ui.example.com
  ingress: { enabled: true, className: traefik, host: ui.example.com, tlsSecret: delbert-web-tls }
```

For your own PostgreSQL (recommended in production) add the block below, after creating the roles as in [install.md](install.md#postgresql-when-you-bring-your-own); the owner needs `CREATEROLE` for the first start.

```yaml
postgresql: { enabled: false }
externalDatabase: { existingSecret: delbert-db }   # keys DATABASE_URL and DATABASE_MIGRATE_URL
```

### B5. Install and check

```sh
helm install delbert deploy/helm/delbert -n delbert -f values-site.yaml --wait --timeout 8m
kubectl -n delbert get pods                    # everything Running and Ready
kubectl -n delbert get svc                     # EXTERNAL-IP of delbert-core and delbert-nats: point the DNS names there
curl --cacert keys/ca.pem https://delbert.example.com:8443/healthz
kubectl -n delbert get secret delbert-env -o jsonpath='{.data.DELBERT_BOOTSTRAP_ADMIN_PASSWORD}' | base64 -d; echo
```

Then log in, change the password, enable MFA. Without an ingress: `kubectl -n delbert port-forward svc/delbert-web 3000:80`.

### B6. Agents and workloads

- **Nodes:** the agent runs on the host of each node, not in a pod: [First agent](#first-agent) on every node.
- **Workloads** (variables, files and secrets in namespaces): the Operator.

```sh
podman build --target operator -t localhost/delbert-operator:latest .     # then make it pullable, as in B1
kubectl apply -f deploy/kubernetes/operator/namespace.yaml
kubectl -n delbert-system create configmap delbert-ca --from-file=ca.pem=keys/ca.pem
kubectl -n delbert-system create secret generic delbert-operator-enroll --from-literal=psk=<enrollment key>
# set DELBERT_CORE_URL and DELBERT_OPERATOR_NAME (the two CHANGE values) in deployment.yaml, then:
kubectl apply -k deploy/kubernetes/operator
kubectl -n delbert-system logs deploy/delbert-operator
```

Each served namespace also needs a `RoleBinding`: [OPERATOR.md](OPERATOR.md).

## First agent

1. In the web UI create a tenant, then an enrollment key bound to the name of the host and to its group. By API:

```sh
API=https://delbert.example.com:8443; CA=ca.pem      # path B: CA=keys/ca.pem
read -rs TOKEN                                       # an API token of your profile (tenants:create, agents:enroll)
auth() { curl -fsS --cacert "$CA" -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' "$@"; }
auth -X POST $API/v1/tenants -d '{"name":"acme"}'
auth -X POST $API/v1/tenants/acme/enrollment-keys -d '{"agent_name":"web-01","groups":["web"],"max_uses":1}'
```

2. On the host, install the agent: [INSTALL-LINUX.md](INSTALL-LINUX.md#5-agents).
3. The agent appears in the UI within seconds. Give it something to do with [examples/quickstart.yaml](../examples/quickstart.yaml) or the policies of the [lab](LAB.md).

## What was run

Path A without the web UI: by hand and in CI. Path B: in CI on a single-node K3s 1.31 with the bundled PostgreSQL. Not run: the web ingress, an external database under Helm, several nodes, the reverse proxy example. Details: [install.md](install.md#how-far-the-installers-are-verified).
