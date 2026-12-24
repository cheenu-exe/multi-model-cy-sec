$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
if (-not (Test-Path '.env')) { throw 'Run .\scripts\docker-setup.ps1 first.' }
docker compose up -d --build
docker compose ps
