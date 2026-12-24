#!/usr/bin/env bash
source "$(dirname "$0")/lib.sh"
if [[ $INSTALLED -eq 1 ]]; then
    systemctl --no-pager --lines=0 status "$SERVICE" redteam-cloudflare 2>/dev/null
fi
as_app "$PY" -m app.cli banner
