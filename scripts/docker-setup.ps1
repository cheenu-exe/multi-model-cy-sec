$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
docker compose version | Out-Null
if (-not (Test-Path '.env')) {
    Copy-Item '.env.example' '.env'
    $rng = New-Object Security.Cryptography.RNGCryptoServiceProvider
    $apiBytes = New-Object byte[] 48; $gatewayBytes = New-Object byte[] 48
    $rng.GetBytes($apiBytes); $rng.GetBytes($gatewayBytes); $rng.Dispose()
    $apiKey = [Convert]::ToBase64String($apiBytes).TrimEnd('=').Replace('+','-').Replace('/','_')
    $gatewaySecret = [Convert]::ToBase64String($gatewayBytes).TrimEnd('=').Replace('+','-').Replace('/','_')
    $content = Get-Content '.env' -Raw
    $content = $content.Replace('API_KEY=', "API_KEY=$apiKey")
    $content = $content.Replace('PARS_GATEWAY_REGISTER_SECRET=', "PARS_GATEWAY_REGISTER_SECRET=$gatewaySecret")
    Set-Content -Path '.env' -Value $content -NoNewline
    Write-Host 'Created .env with generated credentials.'
    Write-Host 'Copy PARS_GATEWAY_REGISTER_SECRET from .env into the Cloudflare Worker secret PARS_REGISTRATION_SECRET.'
} else { Write-Host 'Existing .env preserved.' }
Write-Host 'Next: deploy gateway/cloudflare-worker, set PARS_GATEWAY_REGISTER_URL and CORS_ORIGINS in .env, then run .\scripts\docker-start.ps1'
