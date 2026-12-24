$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
docker compose ps
docker compose logs --tail=40 api cloudflared registrar
