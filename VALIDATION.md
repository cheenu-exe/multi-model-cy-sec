# Verification Record

This record describes checks run against the generated source tree in the available execution environment. It is not a claim that the application has been installed or exercised on the Dell Debian host.

## Automated checks

| Check | Result |
|---|---|
| Python compilation | `python -m compileall -q app tests` passed |
| Automated test suite | **33 passed** |
| API authentication | TestClient verifies missing/wrong keys are rejected and Bearer/API-key auth works |
| Four-agent registration | TestClient verifies exactly `recon`, `vapt`, `pentest`, `report` are exposed |
| Workflow and reports | Demo assessment completes Recon → VAPT → Report; JSON, Markdown, HTML and PDF outputs are returned |
| Approval gate | Active-scan workflow pauses at `awaiting_approval`; Pentest runs only after authenticated approval |
| Finding metadata | CVSS/vector, CWE, CVE, OWASP, confidence, status, impact, business impact, remediation and false-positive notes survive persistence and reports |
| Evidence integrity | SHA-256 verification, update/delete trigger rejection, secret redaction and v2 hash backfill tests pass |
| Database migration | v1 and v2 migration tests pass; incompatible schema is rejected without schema-version overwrite |
| Scope validation | Exact allowlist, private CIDR, loopback/special-use rejection and DNS rebinding tests pass |
| Agent evidence context | Role-scoping tests verify Recon, VAPT, Pentest and Report receive their intended evidence sets; v2 context roles are normalized and derived-agent jobs copy source evidence/findings without mutating the source |
| Subprocess runner | Fixed executable test passes; cancellation test verifies a running child process is terminated; IPv4/IPv6 URL construction is tested |
| Tunnel configuration | Valid and invalid named-tunnel hostname/config rendering tests pass |

## Not run / not verified

- The original `PARS-personal-ai-red-team-server.zip` was unavailable, so no comparison or code merge against that source was possible.
- Real Nmap, WhatWeb, FFUF, Nikto, HTTPX or Subfinder scans were not launched. The approval test mocks the scanner collectors; the subprocess tests use a local Python child process only. No public target was scanned.
- Smolagents/LiteLLM live request behavior, OpenRouter credentials/model availability, remote Ollama, and generic external model endpoints were not exercised. The current execution environment did not have the complete pinned provider stack installed.
- The Debian installer and privileged apt operations were not run.
- No live Cloudflare tunnel or public URL was created. Named-tunnel config rendering and validation tests passed.
- systemd service installation/start, Docker image build, and operation/performance on the actual 4 GB Dell were not run.
- No CVE/NVD enrichment service, automatic CVSS calculation engine, HTTPS/TLS assessment, authentication testing, authorization testing or injection validation is included.

The ZIP archive is separately checked for CRC integrity and expected project files after packaging. Review `RESTORATION.md` and `SECURITY.md` before enabling active scans or publishing the API.
