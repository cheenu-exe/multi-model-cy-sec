#!/usr/bin/env bash
# Start the backend (systemd if installed, else a background process). --foreground to stay attached.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
[[ -x $PY ]] || die "Run ./scripts/install.sh first"

if [[ ${1:-} == --foreground && $INSTALLED -eq 0 ]]; then
    cd "$APP_DIR"; exec env PARS_ENV_FILE="$ENV_FILE" "$PY" -m app.cli serve
fi
if healthy; then
    warn "Something already answers on port $(api_port); not starting a second copy"
elif [[ $INSTALLED -eq 1 ]]; then
    as_root systemctl start "$SERVICE"
else
    mkdir -p "$LOG_DIR" "$DATA_DIR"
    cd "$APP_DIR"
    PARS_ENV_FILE="$ENV_FILE" nohup "$PY" -m app.cli serve </dev/null >>"$LOG_DIR/console.log" 2>&1 &
    echo $! > "$DATA_DIR/server.pid"
fi
for _ in $(seq 90); do healthy && break; sleep 1; done   # HDD imports can be slow
as_app "$PY" -m app.cli banner || die "Backend did not start. See $LOG_DIR (or journalctl -u $SERVICE)"
