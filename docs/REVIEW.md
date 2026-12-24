# Delbert - Project review, 2026-12-24

What a fresh installation from the packages, the CI history and a reading of the documentation showed. It is not a security review of the code ([SECURITY-REVIEW.md](SECURITY-REVIEW.md)). Priorities: **P1** before the first release, **P2** before production, **P3** later.

**Verdict.** The product works end to end on Linux: Core, proxy, agents, secrets, drift repair and rollback ran from the packages. What holds it back is the way to production: no release, dependencies with known vulnerabilities, defects that only a real installation shows.

## Found

| # | P | Finding | Evidence | State |
|---|---|---------|----------|-------|
| 1 | 1 | The `audit` workflow is red on `main` at every run since it was added (4 of 4) and nobody was told. Vulnerabilities in 6 crates: `serde_json`, `url`, `kube-client`, `curve25519-dalek`, `libsqlite3-sys`, `zip`. Compatible updates exist for the first three. `serde_json` first: the Core and the proxy parse JSON from the network before authentication. For `curve25519-dalek` the advisory limits the problem to nightly builds with AVX-512, which is not how Delbert is built; `libsqlite3-sys` is in `Cargo.lock` but not in the build | runs of 2026-12-07 to 12-21; RUSTSEC-2026-0650, -0649, -0659, -0592, -0600, -0620, -0459, -0429, -0545, -0548 | **fixed** the same day, `cargo audit` passes (the four exceptions reviewed earlier, for `quick-xml`, `rsa` and `crypto-bigint`, are still needed): compatible updates, then `ed25519-dalek` 3, `nkeys` 0.6, `age` 0.13, `sqlx` 0.9, `async-nats` 0.53 without its `nkeys` feature (it still needs the old one). Warnings stay for unmaintained crates |
| 2 | 1 | Web UI: 4 `npm audit` entries, 1 high (`dompurify` through `monaco-editor` 0.57), and `next` 16.4.2 (fixed in 16.5.3). CI never runs `npm audit` | `npm audit` | **fixed** the same day (`next` 16.5.3, `semver`, `monaco-editor` 0.58.0) and checked by the `audit` workflow. Two DOMPurify advisories inside Monaco are reviewed exceptions with their reason in `web/scripts/audit.mjs`: no Monaco release ships the fix |
| 3 | 1 | Own PostgreSQL (packages, or Helm with `externalDatabase`): the documented roles stop the first start at migration 5, "permission denied to create role". The bundled database hides it: its owner is a superuser | lab, first run | **fixed:** the migration looks for the role first; databases that ran its old text are taken over (`migrate.rs`, `tests/migrate.rs`) |
| 4 | 1 | `delbert-agent.service` has `ProtectHome=read-only`: `create_home: true` and files under `/home` always fail with the package, although [POLICY.md](POLICY.md) recommends `authorized_keys` | lab: `useradd` exit 12, account left without home | **fixed:** `ProtectHome` removed from the agent's unit; the lab's baseline policy creates a home directory |
| 5 | 1 | No release: every guide starts with a build, and the download path of `install-agent.sh` has never run | GitHub: 0 releases | open ([PLAN.md](PLAN.md) 0.5) |
| 6 | 2 | The certificates of the Core and NATS expire after 365 days, with no renewal, no warning and no procedure | code of `delbert-pki`; procedure run in the lab | procedure written ([ROTATION.md](ROTATION.md)); a warning is missing |
| 7 | 2 | Packaged examples used `tls://127.0.0.1:4222`, but certificates hold DNS names only | read in the code, failure not reproduced | examples fixed |
| 8 | 2 | [install.md](install.md) suggested adding NATS to a group that can read its key; the obvious group, `delbert`, also reads the CA key | reading | fixed |
| 9 | 2 | The site's NATS did not follow the renewal of the proxy's certificate | reading of [ROTATION.md](ROTATION.md) | drop-in added and used by the lab; a real renewal not run |
| 10 | 2 | The web UI had no installation without containers | reading | archive, unit and guide added; the release workflow publishes them |

## Missing, by theme

| Theme | What | P |
|-------|------|---|
| Operations | no metrics endpoint and no alerting guide; certificate expiry not shown; backups left to the administrator | 2 |
| Availability | one Core, one NATS, one proxy per site | 2 |
| Identity | LDAP/AD and SAML, required by `CLAUDE.md` | 2 |
| Audit (NIS2) | SIEM connector, retention, scheduled export | 2 |
| Conflicts | `specificity`, overrides, resolution records | 2 |
| Tests | two web e2e tests fail, also before the updates (`governance.spec.ts:122`, `shared.spec.ts:6`; run with a plain-HTTP Core, cause not examined); web e2e, Operator, RPM host, proxy renewal are not in CI | 2 |
| Distribution | apt/dnf repository, arm64 images, signed MSI | 3 |
| Windows | preview: no packages, ACLs or remediation | 3 |

The full inventory is [ROADMAP.md](ROADMAP.md).

## Suggested order

Done on 2026-12-24: dependencies, findings 1 to 4, the web archive in the release, the lab in CI. Next:

1. Tag `v0.1.0`, then run the lab from the published files.
2. An RPM host, and machines that are not virtual.
3. Certificate expiry in the console and a metrics endpoint, then the rest of [PLAN.md](PLAN.md).
