#!/usr/bin/env bash
# Create a named Cloudflare Tunnel for this backend. Needs a domain managed by Cloudflare (free plan is fine).
# Usage: configure_named_tunnel.sh api.example.com [tunnel-name]
set -euo pipefail
ETC=/etc/cloudflared-redteam
PORT="${API_PORT:-8000}"

render() { # <tunnel-uuid> <hostname> <output-file>
    [[ "$1" =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ ]] || { echo "Invalid tunnel ID" >&2; return 1; }
    [[ "$2" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]] || { echo "Invalid hostname: $2" >&2; return 1; }
    if ! [[ "$PORT" =~ ^[1-9][0-9]{0,4}$ ]] || (( PORT>65535 )); then echo "Invalid API_PORT" >&2; return 1; fi
    cat > "$3" <<YAML
tunnel: $1
credentials-file: $ETC/$1.json
ingress:
  - hostname: $2
    service: http://127.0.0.1:$PORT
  - service: http_status:404
YAML
}

if [[ "${1:-}" == "--render" ]]; then
    render "$2" "$3" "$4"
    exit
fi

HOSTNAME_ARG="${1:?Usage: $0 api.example.com [tunnel-name]}"
NAME="${2:-redteam-ai}"
source "$(dirname "$0")/lib.sh"
[[ $INSTALLED == 1 ]] || die "Install the backend systemd service first"
check_publication
PORT="$(api_port)"
[[ "$NAME" =~ ^[A-Za-z0-9][A-Za-z0-9-]{0,60}$ ]] || die "Invalid tunnel name"
render 00000000-0000-0000-0000-000000000000 "$HOSTNAME_ARG" /dev/null
command -v cloudflared >/dev/null || { echo "Run scripts/install_cloudflared.sh first" >&2; exit 1; }

[[ -f "$HOME/.cloudflared/cert.pem" ]] || cloudflared tunnel login   # prints a URL to open in a browser
tunnel_id() { cloudflared tunnel list --output json | python3 -c \
    'import json,sys; print(next((t["id"] for t in json.load(sys.stdin) or [] if t["name"]==sys.argv[1]), ""))' "$NAME"; }
ID="$(tunnel_id)"
if [[ -z "$ID" ]]; then
    cloudflared tunnel create "$NAME"
    ID="$(tunnel_id)"
fi
CRED="$HOME/.cloudflared/$ID.json"
[[ -f "$CRED" ]] || { echo "Credentials for tunnel $NAME are not on this machine ($CRED). Use another name." >&2; exit 1; }

TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT
render "$ID" "$HOSTNAME_ARG" "$TMP"
cloudflared tunnel route dns "$NAME" "$HOSTNAME_ARG"

id redteam-tunnel >/dev/null 2>&1 || sudo useradd --system --no-create-home --shell /usr/sbin/nologin redteam-tunnel
sudo install -d -m 0750 -o root -g redteam-tunnel "$ETC"
sudo install -m 0640 -o root -g redteam-tunnel "$TMP" "$ETC/config.yml"
sudo install -m 0640 -o root -g redteam-tunnel "$CRED" "$ETC/$ID.json"
sudo install -m 0644 "$ROOT/systemd/redteam-cloudflare.service" /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable redteam-cloudflare.service
sudo systemctl restart redteam-cloudflare.service
DATA="$ROOT/data"
[[ -d /var/lib/redteam-ai-server ]] && DATA=/var/lib/redteam-ai-server
echo "https://$HOSTNAME_ARG" | sudo tee "$DATA/named_tunnel_url.txt" >/dev/null
sudo chmod 644 "$DATA/named_tunnel_url.txt"
echo "Tunnel configured. Check: sudo systemctl status redteam-cloudflare"
echo "Then verify: curl https://$HOSTNAME_ARG/health"
