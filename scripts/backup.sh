#!/usr/bin/env bash
# Consistent online backup of the database (history, findings, reports, targets). Secrets are excluded.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
dest="${1:-$ROOT/backups}"
mkdir -p "$dest"; chmod 700 "$dest"
file="$dest/pars-$(date +%Y%m%d-%H%M%S).db"
runner=(python3); [[ $INSTALLED -eq 1 ]] && runner=(as_root python3)
umask 077
"${runner[@]}" -c 'import sqlite3,sys; s=sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True); d=sqlite3.connect(sys.argv[2]); s.backup(d); d.close(); s.close()' \
    "$DATA_DIR/pars.db" "$file"
[[ $INSTALLED -eq 1 ]] && as_root chown "$(id -u):$(id -g)" "$file"
ok "Backup written to $file"
echo "Restore: stop the server, copy it over $DATA_DIR/pars.db (remove pars.db-wal/-shm), start again."
