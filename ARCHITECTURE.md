# PARS Architecture

## Runtime flow

```mermaid
flowchart TD
    A[API Gateway<br/>API Key · Rate Limit · Request Validation] --> B[SQLite Job Queue]
    B --> C[Sequential Worker<br/>One Job at a Time]
    C --> D[Recon Agent<br/>DNS/dig · Subfinder · Nmap · WhatWeb · FFUF · HTTPX]
    D --> E[Immutable Evidence Register<br/>SHA-256 · Source · Target · Timestamp]
    E --> F[VAPT Agent<br/>Evidence Correlation · OWASP · CWE]
    F --> G{Active validation requested?}
    G -- No --> I[Report Agent]
    G -- Yes --> H{Explicit API Approval?}
    H -- No --> J[awaiting_approval]
    J -- Approve --> K[Pentest Agent<br/>Read-only Checks]
    K --> E
    H -- Cancel --> L[cancelled]
    I --> M[JSON · Markdown · HTML · PDF]
    K --> I
```

## Agent boundaries

### Recon Agent

Resolves the exact approved hostname or IP. Passive DNS evidence is collected by default. When `ACTIVE_SCANNING_ENABLED=true` and a job explicitly requests `active_scan=true`, the agent may invoke fixed Nmap, WhatWeb, FFUF and ProjectDiscovery HTTPX command profiles. Optional Subfinder is used only when the approved target has subdomain scope enabled; its results are resolved and recorded but not scanned automatically. All tools receive bounded timeouts and output. DNS is re-resolved before scanner calls; the resolved IP set must match the pinned set. The scanners are invoked with argument arrays, never a shell command.

### VAPT Agent

Consumes actual stored reconnaissance evidence. Deterministic analysis creates potential findings for specific observable conditions such as missing recommended HTTP headers, HTTP server-banner disclosure, cookie attributes requiring review, and selected sensitive-path responses. Findings preserve confidence, evidence IDs, OWASP/CWE metadata and remediation. The agent does not invent CVEs, CVSS scores or unsupported service vulnerabilities. Optional Nikto is bounded and only runs when the active scan option is enabled.

### Pentest Agent

Runs only when active validation was requested and the job has been explicitly approved. The implemented validator repeats HTTP port-80 security-header observations without following redirects or changing target state. HTTPS/TLS, authentication/authorization, input validation and injection checks are not implemented. Unsupported validation classes remain potential or inconclusive and are not silently marked validated.

### Report Agent

Builds the report from the complete in-process assessment record and the immutable evidence register. Model commentary is optional and advisory. Reports carry scope, methodology, limitations, finding metadata and evidence references.

## Trust boundaries

- The API can create jobs but cannot add approved targets.
- The local CLI is the authority for target registration.
- A job is not a shell command. Scanner flags are constant in code.
- Scanner outputs are data, not instructions to agents.
- LLMs receive bounded, redacted, role-scoped evidence context (Recon-only for Recon, Recon/VAPT records for VAPT, linked candidate evidence for Pentest, and the complete record for Report) and return Pydantic-validated fields.
- API credentials are not persisted with jobs; only a non-reversible configuration fingerprint is stored.
- Evidence records are append-only through normal application operations. Hashes detect changes to stored payloads but do not provide administrator-proof non-repudiation.

## Hardware profile

The intended Dell host is a low-memory Debian x86_64 system (2 cores / 4 threads, 4 GB RAM, HDD). PARS uses one Uvicorn worker, one background job worker, SQLite, sequential scanners and serial inference by default. Scanner processes can be terminated by job cancellation; an in-flight model-provider request may finish before the worker observes the cancellation. Remote inference through OpenRouter, external OpenAI-compatible providers or a trusted private Ollama host is supported; the out-of-box mode is synthetic demo. Local GPU is not required.
