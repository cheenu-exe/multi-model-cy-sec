#!/usr/bin/env bash
# Temporary public HTTPS URL via a Cloudflare Quick Tunnel.  Usage: start_tunnel.sh [start|stop]
set -euo pipefail
source "$(dirname "$0")/lib.sh"
RUN="$ROOT/data/tunnel"; PIDFILE="$RUN/cloudflared.pid"; LOG="$RUN/cloudflared.log"
URL_FILE="$DATA_DIR/tunnel_url.txt"

stop_tunnel() {
    if [[ -f $PIDFILE ]]; then
        pid="$(cat "$PIDFILE")"
        if grep -qa cloudflared "/proc/$pid/cmdline" 2>/dev/null; then kill "$pid"; fi
        rm -f "$PIDFILE"
    fi
    if [[ -f $URL_FILE ]]; then
        if [[ $INSTALLED -eq 1 ]]; then as_root rm -f "$URL_FILE"; else rm -f "$URL_FILE"; fi
    fi
}
if [[ ${1:-start} == stop ]]; then stop_tunnel; exit 0; fi

command -v cloudflared >/dev/null || die "cloudflared is not installed: ./scripts/install_cloudflared.sh"
check_publication
boot="$(curl --noproxy '*' -fsS --max-time 3 "http://127.0.0.1:$(api_port)/health" | python3 -c 'import json,sys; print(json.load(sys.stdin)["instance"])')"
[[ -f $HOME/.cloudflared/config.yml || -f $HOME/.cloudflared/config.yaml ]] &&
    die "Quick Tunnels do not work while ~/.cloudflared/config.yml exists; rename it first"

stop_tunnel
mkdir -p "$RUN"; : > "$LOG"
nohup cloudflared tunnel --no-autoupdate --metrics 127.0.0.1:20242 --url "http://127.0.0.1:$(api_port)" >"$LOG" 2>&1 &
echo $! > "$PIDFILE"
url=""
for _ in $(seq 45); do
    url="$(grep -oE 'https://[a-z0-9]+(-[a-z0-9]+)+\.trycloudflare\.com' "$LOG" | head -1 || true)"
    [[ -n $url ]] && break
    kill -0 "$(cat "$PIDFILE")" 2>/dev/null || break
    sleep 1
done
[[ -n $url ]] || { tail -20 "$LOG" >&2; stop_tunnel; die "No tunnel URL was issued"; }

echo "URL issued; checking that it reaches this backend..."
for _ in $(seq 30); do
    if grep -qF "$boot" <<< "$(curl -fsS --max-time 5 "$url/health" 2>/dev/null)" &&
        [[ $(curl --max-time 5 -sS -o /dev/null -w '%{http_code}' "$url/api/v1/jobs" || true) == 401 ]]; then
        if [[ $INSTALLED -eq 1 ]]; then echo "$url" | as_root tee "$URL_FILE" >/dev/null; as_root chmod 644 "$URL_FILE"
        else mkdir -p "$DATA_DIR"; echo "$url" > "$URL_FILE"; fi
        printf '\nPUBLIC BACKEND URL:\n%s\n\nSaved to %s\n' "$url" "$URL_FILE"
        echo "It is temporary and changes on every restart. API calls need the X-API-Key header."
        exit 0
    fi
    sleep 2
done
stop_tunnel
die "Public health or unauthenticated rejection could not be verified. Tunnel stopped. Check $LOG"
