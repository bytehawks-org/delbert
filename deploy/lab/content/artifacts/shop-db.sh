#!/bin/sh
# Managed by Delbert (policy "mysql"). `check`: is /etc/mysql/shop-db.sql, as it is now, already
# applied? `apply`: apply it. The database keeps the hash of the file it was built from, so a
# rotated password (another file) is applied and an unchanged one is not.
set -eu
SQL=/etc/mysql/shop-db.sql
HASH="$(sha256sum "$SQL" | cut -d' ' -f1)"
case "${1:-}" in
    check)
        test "$(mysql -NBe 'SELECT hash FROM shop.delbert_applied' 2>/dev/null)" = "$HASH"
        ;;
    apply)
        mysql <"$SQL"
        mysql -e "CREATE TABLE IF NOT EXISTS shop.delbert_applied (hash CHAR(64)); DELETE FROM shop.delbert_applied; INSERT INTO shop.delbert_applied VALUES ('$HASH')"
        ;;
    *) echo "usage: shop-db check|apply" >&2; exit 64 ;;
esac
