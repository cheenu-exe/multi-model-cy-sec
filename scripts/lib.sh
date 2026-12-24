# shellcheck shell=bash disable=SC2034
# Shared by the scripts. Uses the systemd installation if there is one, otherwise this folder.
umask 077
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SERVICE=redteam-ai-server
SYS_ENV=/etc/redteam-ai-server/env
ok()   { echo "[OK] $*"; }
warn() { echo "[!!] $*" >&2; }
die()  { warn "$*"; exit 1; }

# (The config folder is not readable by normal users, so test for the installed code instead.)
if [[ -e /etc/systemd/system/$SERVICE.service && -d /opt/redteam-ai-server/.venv ]]; then
    INSTALLED=1; APP_DIR=/opt/redteam-ai-server; ENV_FILE=$SYS_ENV
    DATA_DIR=/var/lib/redteam-ai-server; LOG_DIR=/var/log/redteam-ai-server
else
    INSTALLED=0; APP_DIR="$ROOT"; ENV_FILE="$ROOT/.env"; DATA_DIR="$ROOT/data"; LOG_DIR="$ROOT/logs"
fi
PY="$APP_DIR/.venv/bin/python"

as_root() { if [[ $EUID -eq 0 ]]; then "$@"; else sudo "$@"; fi; }

# Run a command as whoever owns the data, from the application folder.
as_app() {
    if [[ $INSTALLED -eq 1 ]]; then
        (cd "$APP_DIR" && as_root runuser -u redteam -- env PARS_ENV_FILE="$ENV_FILE" "$@")
    else
        (cd "$APP_DIR" && env PARS_ENV_FILE="$ENV_FILE" "$@")
    fi
}

# Read one value from the env file without executing it.
env_value() {
    local reader=(cat)
    [[ -r $ENV_FILE ]] || reader=(as_root cat)
    "${reader[@]}" "$ENV_FILE" 2>/dev/null | sed -n "s/^$1=//p" | tail -n1 | tr -d "\"'\r"
}

api_port() { local p; p="$(env_value API_PORT)"; echo "${p:-8000}"; }
healthy() {
    curl --noproxy '*' -fsS --max-time 3 "http://127.0.0.1:$(api_port)/health" 2>/dev/null | grep -q '"service":"redteam-ai-server"'
}
check_publication() {
    healthy || die "PARS must be running on loopback"
    as_app "$PY" -m app.cli check-publication || die "API authentication check failed"
}
