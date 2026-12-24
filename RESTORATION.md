# PARS Restoration and Integration Notes

## Source files available for this build

Only one source archive was available in the upload: `PARS-Evidence-Review-v2(1).zip`. The separately referenced `PARS-personal-ai-red-team-server.zip` was not included. The original project source, its implementation details and any native Rust code therefore could not be inspected or merged. The four-agent design below is restored from the explicit project requirements, not from a verified copy of the missing archive.

## Architecture comparison

| Area | Uploaded Evidence Review v2 | PARS final build |
|---|---|---|
| Agent registry | `inventory`, `priority`, `review`, `report` | `recon`, `vapt`, `pentest`, `report` |
| Assessment input | Submitted records only; target is a case label | Exact allowlisted host/IP with DNS authorization and pinned addresses |
| Reconnaissance | No network discovery or scanner execution | Passive DNS by default; optional bounded Nmap, WhatWeb, FFUF, HTTPX and approved passive subdomain enumeration |
| VAPT | Prioritizes submitted records | Evidence-led deterministic checks, OWASP/CWE mapping where supported, optional bounded Nikto output retention |
| Pentest | Human review stage, not a network validation agent | Operator-approved repeat read-only HTTP header validation; no exploit framework |
| Evidence | Append-only content table and SQL triggers | Central register, secret redaction, canonical JSON, SHA-256 hash, verification endpoint and append-only SQL triggers |
| Findings | Core fields plus permissive extra values | Strict Pydantic schema for CVSS/CVSS vector, CWE/CVE, OWASP, confidence, validation status, impacts, remediation and false-positive notes |
| Model profiles | Per-role model settings without per-role credential fields | Per-agent provider/model/credential/limits with shared-key fallback and non-secret profile fingerprints |
| Context passed to agents | Shared evidence-review context | Role-specific bounded context: Recon-only, Recon/VAPT, Pentest linked candidates, complete Report context |
| Workflow | Sequential review roles with approval for review stage | Sequential Recon → VAPT → optional approval-gated Pentest → Report; persistent job states and cancellation |
| Persistence | SQLite jobs, assets, findings, reports, approvals, stages and audit rows | Retains v2 schema and adds evidence hashes and model-usage table; v2 evidence hashes are backfilled |
| Deployment | Local Debian scripts, systemd and Cloudflare support | Retained and updated; API binds to loopback by default and tunnel scripts verify backend identity and auth rejection |

## Retained v2 foundations

- FastAPI application, API-key authentication, error envelope, rate limiting and OpenAPI support.
- SQLite job queue, assets, findings, report store, approved-target registry, stage history, approvals and execution log tables.
- Sequential background worker and duplicate-job protection.
- Smolagents/LiteLLM model adapter pattern and per-role model selection, expanded to role-specific credentials and model usage records.
- JSON, Markdown, HTML and PDF report generation.
- Debian installation/start/stop/status/backup scripts, systemd units and Cloudflare Quick/Named Tunnel scripts.
- Database migration versioning and evidence update/delete triggers.

## Newly implemented or substantially changed

- Four canonical agent modules and sequential assessment workflow.
- Exact hostname/IP scope validation, constrained private CIDRs, DNS rebinding checks and IP-pinned scanner arguments.
- Fixed-command subprocess runner with output caps, timeouts, process-group cleanup and active scanner cancellation.
- Recon tool adapters for DNS, Nmap XML, WhatWeb, FFUF, HTTPX, optional Subfinder and bounded HTTP metadata collection.
- Evidence-led VAPT checks with explicit potential/validated/false-positive/inconclusive dispositions.
- Approval-gated Pentest Agent limited to read-only HTTP port-80 response-header validation.
- Dedicated evidence register with redaction, content hashing, migration backfill and integrity verification.
- Complete finding metadata in request schemas, persistence and all report formats.
- Role-specific model context filters and per-role API key overrides.
- Tests for v2 migration, context scoping, evidence immutability/redaction, scope validation, approval transitions and cancellation.

## Known limitations

- The missing original PARS archive prevents source-level verification or recovery of any original modules beyond the supplied specification.
- Pentest validation is limited to read-only HTTP port-80 security-header checks. No HTTPS/TLS, authentication, authorization, injection or state-changing validation is implemented.
- CVE/CVSS enrichment is not automatic. Supplied CVE/CVSS metadata is preserved; generated findings leave those fields empty unless evidence directly supports them.
- Nikto output is retained as scanner evidence for analyst review; arbitrary Nikto output is not automatically converted into structured findings.
- ProjectDiscovery HTTPX and Subfinder are optional binaries. Their availability depends on the host installation.
- No native Rust component is included. Python is the complete implementation; `rust/` documents the optional extension boundary because the original Rust source was not supplied.
- SQLite hashes and triggers do not protect against a privileged administrator who can rewrite both evidence and hashes. Signed off-host evidence manifests are not implemented.
- Live scanners, remote model providers, Cloudflare tunnels, systemd installation, Docker build and performance on the actual 4 GB Dell were not exercised in this build environment.
