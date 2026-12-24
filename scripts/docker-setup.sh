#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
command -v docker >/dev/null || { echo "Docker is required. Install Docker Engine and the Compose plugin first." >&2; exit 1; }
docker compose version >/dev/null
if [[ ! -f .env ]]; then
  cp .env.example .env
  API_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
  REG_SECRET="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
  API_KEY="$API_KEY" REG_SECRET="$REG_SECRET" python3 - <<'PY'
import os
from pathlib import Path
p = Path('.env')
s = p.read_text()
s = s.replace('API_KEY=', 'API_KEY=' + os.environ['API_KEY'], 1)
s = s.replace('PARS_GATEWAY_REGISTER_SECRET=', 'PARS_GATEWAY_REGISTER_SECRET=' + os.environ['REG_SECRET'], 1)
p.write_text(s)
PY
  chmod 600 .env
  echo "Created .env with a unique API key and gateway registration secret."
  echo "IMPORTANT: Copy PARS_GATEWAY_REGISTER_SECRET from .env into the Cloudflare Worker secret PARS_REGISTRATION_SECRET."
else
  echo "Existing .env preserved."
fi
mkdir -p data logs
chmod 700 data logs
printf '\nNext steps:\n'
printf '  1. Configure gateway/cloudflare-worker/wrangler.toml and deploy the Worker (see gateway/cloudflare-worker/README.md).\n'
printf '  2. Set PARS_GATEWAY_REGISTER_URL in .env to the deployed Worker URL plus /_register.\n'
printf '  3. Set CORS_ORIGINS in .env to your exact Vercel origin.\n'
printf '  4. Start PARS: docker compose up -d --build\n'
