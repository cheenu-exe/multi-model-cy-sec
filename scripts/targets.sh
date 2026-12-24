#!/usr/bin/env bash
# Manage allowlisted hosts with targets.sh list, add HOST [--cidr CIDR] [--allow-subdomains], or remove HOST.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
[[ $# -gt 0 ]] || set -- list
as_app "$PY" -m app.cli targets "$@"
