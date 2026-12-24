#!/bin/sh
# Build the archive of the web UI for hosts without containers (docs/INSTALL-LINUX.md "The web UI
# without containers"): dist/delbert-web-<version>.tar.gz. Used by the release workflow and the lab.
#
#   packaging/build-web.sh <version> [output directory]
#
# Needs Node.js 22.
set -eu

VERSION="${1:?version, e.g. 0.1.0}"
OUT="${2:-dist}"
cd "$(dirname "$0")/.."
mkdir -p "$OUT"

# The web UI: the standalone server of Next.js with its static files, architecture independent
# but for optional native modules. Built in a copy, so the working copy stays clean.
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
tar -C web --exclude=./node_modules --exclude=./.next -cf - . | tar -C "$WORK" -xf -
(
    cd "$WORK"
    npm ci --no-audit --no-fund
    WEB_SESSION_SECRET=build-time-placeholder-not-used NEXT_TELEMETRY_DISABLED=1 npm run build
    cp -r .next/static .next/standalone/.next/static
    cp -r public .next/standalone/public
)
tar -C "$WORK/.next/standalone" --owner=0 --group=0 --mode=u=rwX,go=rX -czf "$OUT/delbert-web-$VERSION.tar.gz" .
