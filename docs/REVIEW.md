# Delbert - Project review, 2026-12-24

What a fresh installation from the packages, the CI history and a reading of the documentation showed. It is not a security review of the code ([SECURITY-REVIEW.md](SECURITY-REVIEW.md)). Priorities: **P1** before the first release, **P2** before production, **P3** later.

**Verdict.** The product works end to end on Linux: Core, proxy, agents, secrets, drift repair and rollback ran from the packages. What holds it back is the way to production: no release, dependencies with known vulnerabilities, defects that only a real installation shows.

## Found

| # | P | Finding | Evidence | State |
|---|---|---------|----------|-------|
| 1 | 1 | The `audit` workflow is red on `main` at every run since it was added (4 of 4) and nobody was told. Vulnerabilities in 6 crates: `serde_json`, `url`, `kube-client`, `curve25519-dalek`, `libsqlite3-sys`, `zip`. Compatible updates exist for the first three. `serde_json` first: the Core and the proxy parse JSON from the network before authentication. For `curve25519-dalek` the advisory limits the problem to nightly builds with AVX-512, which is not how Delbert is built; `libsqlite3-sys` is in `Cargo.lock` but not in the build | runs of 2026-12-07 to 12-21; RUSTSEC-2026-0650, -0649, -0659, -0592, -0600, -0620, -0459, -0429, -0545, -0548 | **mostly fixed** the same day: `serde_json`, `url`, `kube`, `zip` (through `utoipa` 6 and `utoipa-swagger-ui` 10), `rustix`, `serde`. **Two left, so `audit` stays red:** `curve25519-dalek` (needs `ed25519-dalek` 3 here and in `nkeys` / `async-nats`) and `libsqlite3-sys` (needs `sqlx` 0.9). Neither affects the binaries as built; update, or accept them in `.cargo/audit.toml` |
| 2 | 1 | Web UI: 4 `npm audit` entries, 1 high (`dompurify` through `monaco-editor` 0.57), and `next` 16.4.2 (fixed in 16.5.3). CI never runs `npm audit` | `npm audit` | **mostly fixed** the same day: `next` 16.5.3, `semver`, `monaco-editor` 0.58.0. Left: two DOMPurify advisories about `SAFE_FOR_TEMPLATES`, an option Monaco does not use; no Monaco release ships the fix (its bundle carries its own 3.4.17). `npm audit` in CI still missing |
| 3 | 1 | Own PostgreSQL (packages, or Helm with `externalDatabase`): the documented roles stop the first start at migration 5, "permission denied to create role". The bundled database hides it: its owner is a superuser | lab, first run | documented; the migration should ask for `CREATE ROLE` only when the role is missing |
| 4 | 1 | `delbert-agent.service` has `ProtectHome=read-only`: `create_home: true` and files under `/home` always fail with the package, although [POLICY.md](POLICY.md) recommends `authorized_keys` | lab: `useradd` exit 12, account left without home | documented; the unit is a decision to take |
| 5 | 1 | No release: every guide starts with a build, and the download path of `install-agent.sh` has never run | GitHub: 0 releases | open ([PLAN.md](PLAN.md) 0.5) |
| 6 | 2 | The certificates of the Core and NATS expire after 365 days, with no renewal, no warning and no procedure | code of `delbert-pki`; procedure run in the lab | procedure written ([ROTATION.md](ROTATION.md)); a warning is missing |
| 7 | 2 | Packaged examples used `tls://127.0.0.1:4222`, but certificates hold DNS names only | read in the code, failure not reproduced | examples fixed |
| 8 | 2 | [install.md](install.md) suggested adding NATS to a group that can read its key; the obvious group, `delbert`, also reads the CA key | reading | fixed |
| 9 | 2 | The site's NATS did not follow the renewal of the proxy's certificate | reading of [ROTATION.md](ROTATION.md) | drop-in added and used by the lab; a real renewal not run |
| 10 | 2 | The web UI had no installation without containers | reading | archive, unit and guide added; not in the release workflow |

## Missing, by theme

| Theme | What | P |
|-------|------|---|
| Operations | no metrics endpoint and no alerting guide; certificate expiry not shown; backups left to the administrator | 2 |
| Availability | one Core, one NATS, one proxy per site | 2 |
| Identity | LDAP/AD and SAML, required by `CLAUDE.md` | 2 |
| Audit (NIS2) | SIEM connector, retention, scheduled export | 2 |
| Conflicts | `specificity`, overrides, resolution records | 2 |
| Tests | two web e2e tests fail, also before the updates (`governance.spec.ts:122`, `shared.spec.ts:6`; run with a plain-HTTP Core, cause not examined); web e2e, Operator, RPM host, proxy renewal and this lab are not in CI | 2 |
| Distribution | apt/dnf repository, arm64 images, signed MSI | 3 |
| Windows | preview: no packages, ACLs or remediation | 3 |

The full inventory is [ROADMAP.md](ROADMAP.md).

## Suggested order

1. Decide the two crates left (update or accept) to get `audit` green; add `npm audit` to CI.
2. Fix findings 3 and 4 in the product, not only in the guides.
3. Tag `v0.1.0`, with the web archive among the artifacts; run the lab from the published files.
4. Run the lab in CI, then on real virtual machines and an RPM host.
5. Certificate expiry in the console and a metrics endpoint, then the rest of [PLAN.md](PLAN.md).
