#!/bin/sh
# Give the NATS server of a site the certificate of its Delbert proxy (docs/install.md
# "A branch-office proxy"). The proxy's identity is private to its own user, and NATS runs as
# another one, so the three files are copied. Installed as /usr/local/sbin/delbert-site-nats-certs
# and run by delbert-proxy.service before every start (delbert-proxy-nats-certs.conf): the proxy
# restarts itself after a certificate renewal, so NATS follows the renewal without anybody.
set -eu

IDENTITY="${DELBERT_IDENTITY_DIR:-/var/lib/delbert-proxy/identity}"
TARGET="${NATS_CERT_DIR:-/etc/nats/certs}"
NATS_GROUP="${NATS_GROUP:-nats}"

install -d -m 0750 -o root -g "$NATS_GROUP" "$TARGET"
changed=0
for file in ca.pem cert.pem key.pem; do
    if ! cmp -s "$IDENTITY/$file" "$TARGET/$file"; then
        # Rename into place: NATS never reads half a file.
        install -m 0640 -o root -g "$NATS_GROUP" "$IDENTITY/$file" "$TARGET/$file.new"
        mv -f "$TARGET/$file.new" "$TARGET/$file"
        changed=1
    fi
done
# --no-block: this runs inside the start of another unit.
if [ "$changed" -eq 1 ] && systemctl is-active --quiet nats-server; then
    systemctl --no-block reload-or-restart nats-server
fi
