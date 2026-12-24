#!/usr/bin/env bash
# Stop the tunnel(s) and the backend.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
"$ROOT/scripts/start_tunnel.sh" stop
if [[ $INSTALLED -eq 1 ]]; then
    [[ -e /etc/systemd/system/redteam-cloudflare.service ]] && as_root systemctl stop redteam-cloudflare
    as_root systemctl stop "$SERVICE"
elif [[ -f $DATA_DIR/server.pid ]]; then
    pid="$(cat "$DATA_DIR/server.pid")"
    # Only signal it if the PID still belongs to our server.
    if grep -qa "app.cli" "/proc/$pid/cmdline" 2>/dev/null; then kill "$pid"; fi
    rm -f "$DATA_DIR/server.pid"
fi
ok "Stopped"
