# PARS Security Model

PARS is intended only for systems the operator owns or is explicitly authorized to assess. Local target allowlisting is a hard requirement for non-demo jobs.

## Scope enforcement

- Targets are fully-qualified hostnames or IP literals, not URLs, paths, wildcard expressions or shell fragments.
- Target registration is local CLI-only; the API cannot add or widen scope.
- CIDR scope is optional for global targets and required for RFC1918, IPv6 ULA and explicitly supported overlay/shared-address ranges. When a CIDR is configured for a hostname, every resolved address must fall inside that specific target registration’s CIDR.
- The CLI limits approved CIDRs to /24 or narrower for IPv4 and /64 or narrower for IPv6.
- Loopback, link-local, multicast, reserved, documentation and unspecified ranges are blocked even if they fall inside a user-supplied CIDR.
- All resolved IPs must be globally routable or inside one of the explicitly supported private/overlay ranges and the registered CIDR. Documentation and other special-use ranges are not made scannable by registering a CIDR. Mixed safe/unsafe DNS answers are rejected.
- DNS answers are rechecked before scanner subprocesses and must match the pinned set.
- Tools receive IP literals; user-controlled redirects are not followed.
- Subdomain enumeration is only considered when explicitly enabled for an approved parent domain.

## Scanner execution

- No API accepts arbitrary commands or scanner arguments.
- Subprocesses use `shell=False`, fixed executable names, constant argument templates, a restricted environment, process-group timeout and streaming stdout/stderr caps.
- One job worker serializes tool use. Nmap is limited to TCP connect, service identification, top 100 ports, low timing, one retry, host timeout and the safe NSE category.
- WhatWeb uses low aggression; FFUF uses a small bundled path list and a low fixed request rate; Nikto uses a bounded tuning/time profile.
- Active scanning is disabled by default and requires both a local configuration switch and `active_scan=true` in the job request.
- Pentest Agent is separately approval-gated. It currently performs only non-destructive HTTP port-80 response-header validation; HTTPS/TLS and application-layer validation are not implemented.

## API and secrets

- Keep `API_HOST=127.0.0.1`. For external access, use Cloudflare Tunnel to the loopback API.
- Every `/api/v1` route requires a 24+ character API key; comparison is constant-time.
- Request size, rate, concurrency, scanner output and scanner execution time are bounded. Job cancellation terminates active scanner subprocesses; an in-flight provider request may finish before the worker exits.
- Provider keys are loaded from environment files, redacted from logs/evidence, and never stored in job configuration. Only a key fingerprint is kept for detecting configuration changes.
- Ollama must use a trusted private/overlay IP and is never exposed through the public tunnel.
- The database file is mode 0600. Data and logs directories are owner-restricted.

## Evidence integrity limits

Evidence is stored as canonical JSON with a SHA-256 digest. SQLite triggers block ordinary UPDATE and DELETE operations. Verification detects content/hash mismatches. This is not cryptographic non-repudiation: an administrator with filesystem/database control could disable triggers or rewrite both content and hash. Use offline backups and export signed evidence manifests outside the host for stronger assurance.

## Operational checklist

1. Register only owned or explicitly authorized targets.
2. Keep `ACTIVE_SCANNING_ENABLED=false` until the tool profiles and scope have been reviewed.
3. Use a dedicated low-privilege Linux account for PARS.
4. Keep the API bound to loopback; expose only through authenticated tunnel ingress.
5. Do not put secrets into manual evidence records.
6. Review candidate findings manually. Model commentary is not a validation result.
7. Back up SQLite and keep at least one copy off-host.
8. Restrict access to `.env`, the database, backups and logs.
