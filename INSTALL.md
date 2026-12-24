# Debian Installation Guide

Target baseline: Debian x86_64, Python 3.11+, 2 GB free disk minimum, 4 GB RAM recommended. The Dell i3 / 4 GB / HDD host is the optimization target; actual performance on that machine has not been measured.

## 1. Extract and install

```bash
unzip PARS-FINAL-PRODUCTION.zip
cd redteam-ai-server
chmod +x scripts/*.sh
./scripts/install.sh
```

The installer checks Debian and architecture, checks RAM/disk, installs available Debian scanner packages, creates `.venv`, installs pinned dependencies, preserves an existing `.env` and SQLite database, creates an API key if needed, runs tests and initializes the schema. It never overwrites an existing `.env` or database.

If the installer cannot install a scanner package because it is absent from the configured Debian repositories, install that tool from its official project distribution. Missing tools are reported as unavailable; PARS does not claim a scan occurred when a tool is absent.

## 2. Configure model profiles

Open `.env` and keep:

```dotenv
API_HOST=127.0.0.1
MODEL_PROVIDER=demo
ACTIVE_SCANNING_ENABLED=false
```

`demo` uses synthetic assessment evidence and only accepts `demo.invalid`. For real targets, switch to `offline` or configure an inference provider. Examples:

```dotenv
# Shared OpenRouter key with distinct models
MODEL_PROVIDER=openrouter
OPENROUTER_API_KEY=your_key_here
RECON_MODEL=openrouter/provider/recon-model
VAPT_MODEL=openrouter/provider/vapt-model
PENTEST_MODEL=openrouter/provider/pentest-model
REPORT_MODEL=openrouter/provider/report-model

# Or use one key per role (overrides shared key)
RECON_API_KEY=
VAPT_API_KEY=
PENTEST_API_KEY=
REPORT_API_KEY=
```

For remote Ollama:

```dotenv
MODEL_PROVIDER=ollama
OLLAMA_BASE_URL=http://192.168.1.50:11434
OLLAMA_MODEL=qwen3:4b
RECON_MODEL=qwen3:4b
VAPT_MODEL=qwen3:4b
PENTEST_MODEL=qwen3:4b
REPORT_MODEL=qwen3:4b
```

The Ollama host must be on a private or trusted overlay-network IP. Do not expose port 11434 through Cloudflare. One inference call runs at a time by default.

The API key is generated at installation and kept in `.env` with restrictive permissions. Keep the file private. Never commit it.

## 3. Start and verify

```bash
./scripts/start.sh
./scripts/status.sh
curl http://127.0.0.1:8000/health
```

API-key check:

```bash
curl -i http://127.0.0.1:8000/api/v1/system/status \
  -H "X-API-Key: $(grep '^API_KEY=' .env | cut -d= -f2-)"
```

The first API request returns OpenAPI/health information only after the API starts. `/health` is intentionally unauthenticated and reveals no configuration.

## 4. Register authorized targets

```bash
# Public host
./scripts/targets.sh add app.example.com --note "Written authorization reference XYZ"

# Parent domain with explicit subdomain permission
./scripts/targets.sh add example.com --allow-subdomains

# Private lab network; use the exact authorized segment
./scripts/targets.sh add lab.example.test --cidr 192.168.56.0/24 --note "Isolated lab subnet"

./scripts/targets.sh list
```

To scan a private lab IP, register the hostname or specific IP with a `/32` or `/128` CIDR inside an RFC1918, IPv6 ULA or supported overlay/shared-address range. Loopback, link-local, multicast, reserved, documentation and unspecified targets remain blocked.

Remove targets with:

```bash
./scripts/targets.sh remove app.example.com
```

## 5. Active scanner opt-in

Active scanners are off by default. Review [SECURITY.md](SECURITY.md), then set `ACTIVE_SCANNING_ENABLED=true` and restart PARS. Only submit `active_scan=true` for a target that has been locally allowlisted. A requested active assessment pauses at the Pentest Agent stage; the authenticated API operator must approve it before validation starts. Cancelling an active scan terminates scanner subprocesses; a provider request already in progress may finish before the worker exits.

On Debian, the installer attempts to install `nmap`, `whatweb`, `ffuf`, `nikto`, and `dnsutils` when packages are available. ProjectDiscovery HTTPX and passive subdomain tools are optional and are not assumed to be installed. Check availability at `/api/v1/system/status`.

## 6. Systemd installation (optional)

```bash
sudo ./scripts/install_systemd.sh
sudo systemctl status redteam-ai-server
journalctl -u redteam-ai-server -f
```

The service runs as an unprivileged `redteam` account. Configuration moves to `/etc/redteam-ai-server/env`, the database to `/var/lib/redteam-ai-server`, and logs to `/var/log/redteam-ai-server`. Existing project data is copied only on first installation when the service database does not exist.

## 7. Cloudflare Tunnel

Quick Tunnel (temporary URL):

```bash
./scripts/install_cloudflared.sh
./scripts/start_tunnel.sh
```

Stop it:

```bash
./scripts/start_tunnel.sh stop
```

Named Tunnel (requires a Cloudflare-managed domain):

```bash
./scripts/configure_named_tunnel.sh api.example.com pars-api
```

The tunnel forwards only to `127.0.0.1:8000`. The scripts save the URL only after checking the backend identity and unauthenticated API rejection. Public API routes still need the API key. Never tunnel Ollama directly.

## 8. Operations

```bash
./scripts/status.sh
./scripts/stop.sh
./scripts/start.sh
./scripts/backup.sh
```

Backups include findings, evidence, reports, jobs and approved targets. They do not include `.env`. Keep backups private and copy one off-host.

## 9. Troubleshooting

- `API_KEY is missing or shorter than 24 characters`: re-run installer or create a strong key, then update `.env`.
- `Target is not in the locally approved target allowlist`: use the local CLI; API requests cannot approve targets.
- `DNS resolved to a private...`: approve the exact private CIDR for the lab target; do not weaken the global check.
- `Active scanning is disabled`: review scope and set `ACTIVE_SCANNING_ENABLED=true` intentionally.
- `tool_not_installed`: install the corresponding optional tool and check `/api/v1/system/status` again.
- Model provider errors: inspect `GET /api/v1/models/status`; verify role-specific model names, provider URL and key. Provider response bodies are intentionally not exposed in error messages.
- Interrupted jobs are marked failed on startup with partial evidence retained. Submit a new assessment rather than editing stored results.
