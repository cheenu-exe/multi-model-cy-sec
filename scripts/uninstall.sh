#!/usr/bin/env bash
# Remove services and virtualenvs. Data and configuration are kept unless --purge is given.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
"$ROOT/scripts/stop.sh" || true
for unit in redteam-cloudflare redteam-ai-server; do
    if [[ -e /etc/systemd/system/$unit.service ]]; then
        as_root systemctl disable --now "$unit" || true
        as_root rm -f "/etc/systemd/system/$unit.service"
    fi
done
if command -v systemctl >/dev/null; then as_root systemctl daemon-reload || true; fi
if [[ -d /opt/redteam-ai-server ]]; then as_root rm -rf /opt/redteam-ai-server; fi
rm -rf "$ROOT/.venv"
if [[ ${1:-} == --purge ]]; then
    read -rp "Delete ALL data, reports and configuration? Type DELETE: " answer
    if [[ $answer == DELETE ]]; then
        as_root rm -rf /etc/redteam-ai-server /var/lib/redteam-ai-server /var/log/redteam-ai-server /etc/cloudflared-redteam
        rm -rf "$ROOT/data" "$ROOT/logs" "$ROOT/.env"
        ok "Purged"
    fi
fi
ok "Uninstalled. OS packages were left in place."
