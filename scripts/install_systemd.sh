#!/usr/bin/env bash
# Install to /opt as an unprivileged service. Re-run to upgrade; config and data are kept.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
[[ $EUID -eq 0 ]] || exec sudo "$0" "$@"
umask 022
command -v systemctl >/dev/null || die "systemd is required"
APP=/opt/redteam-ai-server; ETC=/etc/redteam-ai-server
DATA=/var/lib/redteam-ai-server; LOGS=/var/log/redteam-ai-server
[[ $ROOT != "$APP" ]] || die "Run this from the extracted project folder, not from $APP"

[[ -f $ROOT/data/server.pid ]] && "$ROOT/scripts/stop.sh"
systemctl stop redteam-ai-server 2>/dev/null || true
id redteam >/dev/null 2>&1 || useradd --system --home-dir "$DATA" --shell /usr/sbin/nologin redteam
install -d -m 0755 "$APP"
install -d -m 0750 -o root -g redteam "$ETC"
install -d -m 0750 -o redteam -g redteam "$DATA" "$LOGS"
if [[ -d "$APP/app" ]]; then
    mv "$APP/app" "$APP/previous-app-$(date +%s)"
fi
cp -a "$ROOT"/{app,scripts,systemd,tests,requirements.txt,requirements-dev.txt,pyproject.toml,.env.example} "$APP"/
[[ -x $APP/.venv/bin/python ]] || python3 -m venv "$APP/.venv"
"$APP/.venv/bin/pip" install --quiet -r "$APP/requirements.txt"
chown -R root:root "$APP"; chmod -R go-w,a+rX "$APP"


if [[ ! -f $ETC/env ]]; then
    source_env="$ROOT/.env"; [[ -f $source_env ]] || die "Run ./scripts/install.sh first"
    { grep -vE '^(DATA_DIR|LOG_DIR)=' "$source_env"; echo "DATA_DIR=$DATA"; echo "LOG_DIR=$LOGS"; } > "$ETC/env"
fi
chown root:redteam "$ETC/env"; chmod 0640 "$ETC/env"

# First install only: carry the existing database (history and approved targets) across.
if [[ ! -f $DATA/pars.db && -f $ROOT/data/pars.db ]]; then
    python3 -c 'import sqlite3,sys; s=sqlite3.connect(sys.argv[1]); d=sqlite3.connect(sys.argv[2]); s.backup(d); d.close(); s.close()' \
        "$ROOT/data/pars.db" "$DATA/pars.db"
    chown redteam:redteam "$DATA/pars.db"; chmod 600 "$DATA/pars.db"
fi

install -m 0644 "$APP/systemd/redteam-ai-server.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now redteam-ai-server
ok "Service installed. Configuration is now $ETC/env (not the project .env)."
cat <<'MSG'
  sudo systemctl start|stop|status|enable|disable redteam-ai-server
  journalctl -u redteam-ai-server -f
MSG
