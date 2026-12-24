# PARS — Personal AI Red Team Server

PARS is a self-hosted, API-first backend for authorized cybersecurity assessments. It targets Debian x86_64 and low-memory hardware by keeping the scanner worker sequential. The out-of-box configuration is a safe synthetic demo; real deployments can route inference to OpenRouter or a trusted remote Ollama host.

**This repository does not include a frontend. It is independent of ECDAT.**

## Four-agent architecture

| Agent | Responsibility | Main integrations |
|---|---|---|
| Recon Agent | DNS inventory, passive subdomain enumeration when enabled, bounded port/service discovery, technology fingerprinting and common-path discovery | dig, optional Subfinder, Nmap, WhatWeb, FFUF, optional ProjectDiscovery HTTPX |
| VAPT Agent | Evidence-led misconfiguration triage and OWASP/CWE mapping | Nmap/FFUF/HTTP evidence, optional bounded Nikto profile |
| Pentest Agent | Approval-gated, non-destructive validation of supported candidate findings | Read-only HTTP response checks |
| Report Agent | Evidence-linked executive and technical reports | JSON, Markdown, HTML and PDF |

The workflow is sequential: **Recon → VAPT → approval gate (when active validation is requested) → Pentest → Report**. With the default `active_scan=false`, PARS performs passive DNS resolution only and skips the Pentest stage. Active scanners are also disabled globally by default.

LLM outputs are advisory and schema-validated. Scanner evidence and deterministic findings remain authoritative; a model cannot change evidence, finding status or scanner observations.

## Quick start — Debian

```bash
unzip PARS-FINAL-PRODUCTION.zip
cd redteam-ai-server
chmod +x scripts/install.sh
./scripts/install.sh
```

Review `.env`, then start the API:

```bash
./scripts/start.sh
```

Check:

```bash
curl http://127.0.0.1:8000/health
```

Authenticated API requests use `X-API-Key` or `Authorization: Bearer ...`. The installer generates a key when `API_KEY` is empty. Read [INSTALL.md](INSTALL.md) before exposing the backend through Cloudflare Tunnel.

## Scope setup

Targets must be explicitly registered through the local CLI. The API cannot expand scope.

```bash
# Public hostname
./scripts/targets.sh add app.example.com --note "Owned test environment"

# Include approved subdomains
./scripts/targets.sh add example.com --allow-subdomains --note "Written authorization on file"

# Private lab: CIDR is mandatory for RFC1918/ULA addresses
./scripts/targets.sh add lab.example.test --cidr 192.168.56.0/24 --note "Isolated Debian lab"

./scripts/targets.sh list
```

Loopback, link-local, multicast, reserved, documentation, and unspecified addresses are blocked even when a CIDR is registered. RFC1918, IPv6 ULA and explicitly scoped overlay/shared-address ranges require a local CIDR. DNS is checked before each scanner subprocess; scanner tools receive pinned IP addresses, and redirect following is disabled or omitted.

## Assessment API

Create a passive assessment:

```bash
curl -sS http://127.0.0.1:8000/api/v1/jobs \
  -H "X-API-Key: $API_KEY" -H "Content-Type: application/json" \
  -d '{"target":"app.example.com"}'
```

Active scan workflow (only after local configuration and target approval):

1. Set `ACTIVE_SCANNING_ENABLED=true` in `.env` and restart PARS.
2. Submit a job with `options.active_scan=true`.
3. PARS performs the configured bounded reconnaissance/VAPT profiles.
4. The job pauses at `awaiting_approval` before Pentest Agent validation.
5. An authenticated operator calls `POST /api/v1/jobs/{job_id}/approve`.

Active validation approval cannot be disabled in request options. Cancel through `POST /api/v1/jobs/{job_id}/cancel`.

Useful routes:

- `GET /health`
- `GET /api/v1/system/status`
- `GET /api/v1/system/resources`
- `GET /api/v1/agents` and `GET /api/v1/agents/{agent_name}`
- `POST /api/v1/agents/{agent_name}/run`
- `POST /api/v1/jobs`, `GET /api/v1/jobs`, `GET /api/v1/jobs/{job_id}`
- `POST /api/v1/jobs/{job_id}/approve` and `/cancel`
- `GET /api/v1/findings` and `/api/v1/findings/{finding_id}`
- `GET /api/v1/evidence`, `GET /api/v1/evidence/{evidence_id}`, `/verify`
- `GET /api/v1/reports` and `/api/v1/reports/{report_id}/download?format=json|md|html|pdf`
- `GET /api/v1/models/status`, `POST /api/v1/models/test`

All `/api/v1/*` routes require API-key authentication. OpenAPI docs are at `/docs` when enabled.

## Model profiles

Configure `RECON_*`, `VAPT_*`, `PENTEST_*`, and `REPORT_*` independently. Each can use `demo`, `offline`, `openrouter`, `ollama`, or `external` provider modes. A per-agent `*_API_KEY` overrides the shared provider key. `MODEL_PROVIDER=offline` produces deterministic local advisory text while scanner functions remain available; `MODEL_PROVIDER=demo` uses synthetic assessment data and only permits `demo.invalid`.

For Ollama, use a trusted private or overlay-network IP in `OLLAMA_BASE_URL`. Do not publish the Ollama port through Cloudflare or bind it to the public interface. Only the FastAPI service is tunnelled, and it remains API-key authenticated.

## Data and integrity

SQLite stores jobs, agent registry, assets, findings, immutable evidence, reports, approvals, execution logs, approved targets and model usage. Evidence content is SHA-256 hashed and protected by update/delete triggers in normal database operations. `/api/v1/evidence/{id}/verify` recomputes the content hash. This detects tampering but cannot stop an administrator who can rewrite the database and hash together; keep offline and off-host backups.

## What this build does not claim

- No unrestricted exploitation, credential theft, brute force, persistence, destructive testing or arbitrary shell endpoint exists.
- Pentest validation currently supports repeatable read-only HTTP security-header checks on plaintext HTTP port 80. HTTPS/TLS validation, authentication bypass, authorization testing, injection testing and state-changing validation are not implemented.
- CVE references and CVSS scores are preserved in submitted metadata but are not automatically populated. A live NVD/CVE enrichment service and CVSS calculation engine are not included.
- Subdomain enumeration requires the optional approved subdomain flag and an installed `subfinder` binary; it is passive and discovered names are not automatically scanned. ProjectDiscovery HTTPX is also optional.
- The original `PARS-personal-ai-red-team-server.zip` was not included in the supplied upload. This build is based on the available Evidence Review v2 archive plus the explicit restoration requirements, not a verified file-by-file merge with the missing archive.

See [ARCHITECTURE.md](ARCHITECTURE.md), [SECURITY.md](SECURITY.md), [INSTALL.md](INSTALL.md), [MIGRATION.md](MIGRATION.md), [RESTORATION.md](RESTORATION.md), and [VALIDATION.md](VALIDATION.md).

## Docker Compose deployment

For the containerized Lenovo/Dell setup, follow [`DOCKER-DEPLOYMENT.md`](DOCKER-DEPLOYMENT.md). It runs the API, Cloudflare Quick Tunnel, and automatic gateway registrar using persistent named volumes. Deploy the free Worker once using [`gateway/cloudflare-worker/README.md`](gateway/cloudflare-worker/README.md).
