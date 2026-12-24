#!/bin/sh
# Build what the lab installs into dist/: the deb/rpm packages and the archive of the web UI.
# No release has been published yet, so this replaces the download. docs/LAB.md
#
#   deploy/lab/build.sh                 build in a container (podman or docker)
#   deploy/lab/build.sh --native        build with the tools of this machine: Rust, cargo-zigbuild
#                                       with zig, nfpm, Node.js 22 (containers/Containerfile.build)
# Options: --version X.Y.Z (default 0.1.0), --arch amd64|arm64 (default: this machine's),
#          --engine podman|docker
set -eu

cd "$(dirname "$0")/../.."
VERSION=0.1.0
ARCH="$(uname -m)"
ENGINE=""
NATIVE=0
while [ $# -gt 0 ]; do
    case "$1" in
        --version) VERSION="$2"; shift 2 ;;
        --arch) ARCH="$2"; shift 2 ;;
        --engine) ENGINE="$2"; shift 2 ;;
        --native) NATIVE=1; shift ;;
        *) sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; exit 64 ;;
    esac
done
case "$ARCH" in
    x86_64 | amd64) TARGET=x86_64-unknown-linux-musl ;;
    aarch64 | arm64) TARGET=aarch64-unknown-linux-musl ;;
    *) echo "unsupported architecture $ARCH" >&2; exit 1 ;;
esac

if [ "$NATIVE" -eq 0 ]; then
    if [ -z "$ENGINE" ]; then
        if command -v podman >/dev/null 2>&1; then ENGINE=podman; else ENGINE=docker; fi
    fi
    "$ENGINE" build -t localhost/delbert-lab-build -f deploy/lab/containers/Containerfile.build deploy/lab/containers
    # Named volumes keep the caches; the result lands in dist/ of the working copy.
    exec "$ENGINE" run --rm --security-opt label=disable -v "$PWD":/src -w /src \
        -v delbert_lab_cargo:/usr/local/cargo/registry -v delbert_lab_target:/src/target \
        localhost/delbert-lab-build deploy/lab/build.sh --native --version "$VERSION" --arch "$ARCH"
fi

packaging/build-packages.sh "$VERSION" "$TARGET" dist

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
tar -C "$WORK/.next/standalone" --owner=0 --group=0 --mode=u=rwX,go=rX -czf "dist/delbert-web-$VERSION.tar.gz" .
ls -l dist
