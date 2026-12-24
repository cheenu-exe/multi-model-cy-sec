#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
[[ -f .env ]] || { echo "Run ./scripts/docker-setup.sh first" >&2; exit 1; }
docker compose up -d --build
docker compose ps
