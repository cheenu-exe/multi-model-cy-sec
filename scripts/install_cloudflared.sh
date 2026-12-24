#!/usr/bin/env bash
# Install cloudflared from Cloudflare's official apt repository.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
if command -v cloudflared >/dev/null; then ok "$(cloudflared --version)"; exit 0; fi
TMP="$(mktemp)"; trap 'rm -f "$TMP"' EXIT
curl -fsSL https://pkg.cloudflare.com/cloudflare-main.gpg -o "$TMP"
as_root install -D -m 0644 "$TMP" /usr/share/keyrings/cloudflare-main.gpg
echo "deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared any main" \
    | as_root tee /etc/apt/sources.list.d/cloudflared.list >/dev/null
as_root apt-get update
as_root apt-get install -y cloudflared
ok "$(cloudflared --version)"
