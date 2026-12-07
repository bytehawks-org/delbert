# Delbert web

Administration UI: Next.js 16 (App Router), React 19, Tailwind CSS 4, TypeScript. Design and milestones: [docs/FRONTEND.md](../docs/FRONTEND.md).

The browser talks only to this server (a backend-for-frontend). The Core's session token lives in an encrypted, `HttpOnly`, `SameSite=Strict` cookie that only this server can open; every Core call is made from the server with a client generated from the Core's OpenAPI document. Strict CSP with a per-request nonce, `Origin` check on state-changing routes, no external fonts, scripts or analytics.

## Develop (no Node needed on the host)

```sh
cd web
podman run --rm -v "$PWD":/web:Z -w /web docker.io/library/node:22-slim npm install
podman run --rm -v "$PWD":/web:Z -w /web docker.io/library/node:22-slim npm run typecheck
```

The API types are generated from `openapi.json`, which the Core prints without a database: `delbert-core --print-openapi > web/openapi.json && npm run gen:api` (commit both; a Core change that breaks the UI shows up as a type error).

## The repository editor (Monaco)

`/content/{source}/edit` uses [Monaco](https://github.com/microsoft/monaco-editor) (MIT). `npm run dev` and `npm run build` first copy it from `node_modules/monaco-editor/min/vs` to `public/monaco/vs` (`scripts/copy-monaco.mjs`; git-ignored), and the browser loads it from this server, never from a CDN. The standalone image already carries `public/`. See [docs/REPOSITORY.md](../docs/REPOSITORY.md) and [docs/FRONTEND.md](../docs/FRONTEND.md); the browser test is `e2e/repo-editor.spec.ts` (needs a prepared source: [docs/TESTING.md](../docs/TESTING.md)).

Monaco bundles its own copy of DOMPurify (3.4.15 in 0.57.0, inlined in `min/vs`). `package.json` overrides the npm package to 3.5.1, so `npm audit` is clean, but the browser still runs the inlined copy. The advisories against 3.4.x need `IN_PLACE`, `SAFE_FOR_TEMPLATES` or the XHTML parser mode; Monaco calls it with `RETURN_DOM_FRAGMENT` only, so they do not apply. Drop the override when a Monaco release carries a fixed DOMPurify.

## Run and test against a Core

The e2e compose stack starts the Core and this UI (see [docs/TESTING.md](../docs/TESTING.md)); then

```sh
podman run --rm --network delbert_default -e WEB_URL=http://web:3000 -e CORE_URL=https://core:8080 \
  -e NODE_EXTRA_CA_CERTS=/pki/ca.pem -v "$PWD/../dev/pki/ca.pem":/pki/ca.pem:ro,Z \
  -v "$PWD":/web:Z -w /web mcr.microsoft.com/playwright:v1.64.1-noble npx playwright test
```

## Configuration (environment)

| Variable | Meaning |
|----------|---------|
| `DELBERT_CORE_URL` | where this server reaches the Core (default `http://localhost:8080`); the Core's CA must be trusted by Node (`NODE_EXTRA_CA_CERTS`) |
| `WEB_CORE_PUBLIC_URL` | where the browser reaches the Core, for single sign-on redirects (default: `DELBERT_CORE_URL`) |
| `WEB_SESSION_SECRET` | 32 bytes, base64url: encrypts the session cookie (required in production) |
| `WEB_PUBLIC_URL` | the UI's public URL, when behind a reverse proxy that does not forward `Host`/`X-Forwarded-*` |
| `WEB_STALE_MINUTES` | dashboard: an agent or proxy silent for longer than this is shown as silent (default 10) |
| `WEB_JS_BUDGET` | performance test: JavaScript bytes on the wire per screen (default 200000) |
| `WEB_INSECURE_COOKIES` | `true` drops the `Secure` flag (plain-HTTP development only) |

For single sign-on set the Core's `DELBERT_UI_URL` to `<UI URL>/auth/callback` and `DELBERT_PUBLIC_URL` to the Core's public address.
