#!/usr/bin/env bash
# One-command installer. Safe to re-run: .env and the database are never overwritten.
umask 077
set -euo pipefail
source "$(dirname "$0")/lib.sh"

trap 'warn "Installation failed at line $LINENO. Fix the error above and re-run; existing data is untouched."' ERR
cd "$ROOT"

echo "== 1/9 Platform"
. /etc/os-release
if [[ $ID != debian && ${PARS_ALLOW_NON_DEBIAN:-0} != 1 ]]; then
    die "This installer targets Debian (found $ID). Set PARS_ALLOW_NON_DEBIAN=1 to try anyway."
fi
[[ $(uname -m) == x86_64 ]] || die "Only x86_64 is supported (found $(uname -m))"
ok "$PRETTY_NAME on $(uname -m)"

echo "== 2/9 Resources"
disk=$(df --output=avail -m "$ROOT" | tail -1 | tr -d ' ')
mem=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
(( disk >= 2000 )) || die "Need 2 GB free disk (have ${disk} MB)"
(( mem >= 1800 )) || warn "Only ${mem} MB RAM; 4 GB is recommended"
ok "${disk} MB disk free, ${mem} MB RAM"

echo "== 3/9 System packages"
need_base=0
if ! command -v curl >/dev/null || ! python3 -c 'import venv,ensurepip,ssl,sqlite3; assert ssl.create_default_context().get_ca_certs()' 2>/dev/null; then
    need_base=1
fi
scanner_packages=()
for pair in "nmap:nmap" "whatweb:whatweb" "ffuf:ffuf" "nikto:nikto" "dig:dnsutils"; do
    binary="${pair%%:*}"; package="${pair##*:}"
    if ! command -v "$binary" >/dev/null 2>&1 && apt-cache show "$package" >/dev/null 2>&1; then
        scanner_packages+=("$package")
    fi
done
if (( need_base )) || (( ${#scanner_packages[@]} > 0 )); then
    as_root apt-get update
fi
if (( need_base )); then
    as_root apt-get install -y --no-install-recommends python3 python3-venv ca-certificates curl fonts-dejavu-core
fi
if (( ${#scanner_packages[@]} > 0 )); then
    as_root apt-get install -y --no-install-recommends "${scanner_packages[@]}"
fi

echo "== 4/9 Python"
python3 -c 'import sys; sys.exit(sys.version_info < (3,11))' || die "Python 3.11+ required"
ok "$(python3 --version)"
echo "== 5/9 Permissions"
[[ $EUID -ne 0 ]] || die "Run install.sh as an unprivileged user"
chmod +x scripts/*.sh

echo "== 6/9 Python environment (slow on an HDD)"
[[ -x .venv/bin/python ]] || python3 -m venv .venv
.venv/bin/pip install --quiet --disable-pip-version-check -r requirements.txt -r requirements-dev.txt
.venv/bin/pip check
ok "Dependencies installed"

echo "== 7/9 Directories and configuration"
install -d -m 0750 data logs reports
if [[ ! -f .env ]]; then
    install -m 0600 .env.example .env
    ok "Created .env"
fi
.venv/bin/python scripts/ensure_key.py
chmod 600 .env
echo "== 8/9 Isolated tests"
.venv/bin/python -m pytest -q -p no:cacheprovider
echo "== 9/9 Database"
.venv/bin/python -m app.cli init-db
ok "Installed. Review .env and run ./scripts/start.sh"
echo "See INSTALL.md for service setup and optional Cloudflare publishing."
