"""Evidence-led deterministic triage. Never invents CVE mappings or scores."""

import hashlib
import json

from app.database import models
from app.models.schemas import Finding


def _make(job, title, description, severity, evidence_ids, *, confidence="medium", owasp="", cwe=None, impact="", remediation=""):
    fields = {"title": title, "asset": job["target"], "evidence_ids": sorted(set(evidence_ids))}
    fingerprint = hashlib.sha256(json.dumps(fields, sort_keys=True).encode()).hexdigest()
    return Finding(
        id=models.new_id(), job_id=job["id"], title=title, description=description, asset=job["target"],
        severity=severity, status="potential", confidence=confidence, evidence_ids=sorted(set(evidence_ids)),
        owasp=owasp, cwe=cwe or [], cves=[], cvss_score=None, cvss_vector=None,
        impact=impact, business_impact=impact, remediation=remediation, false_positive_notes="",
        fingerprint=fingerprint, demo=job["demo"],
    )


def analyze(job, evidence):
    findings = []
    header_items = [e for e in evidence if e.get("evidence_type") == "http_headers"]
    for item in header_items:
        try:
            data = json.loads(item["data"])
        except (TypeError, json.JSONDecodeError):
            continue
        if not data.get("ok"):
            continue
        headers = {str(k).lower(): str(v) for k, v in data.get("headers", {}).items()}
        missing = [h for h in ("content-security-policy", "x-content-type-options", "x-frame-options", "referrer-policy") if not headers.get(h)]
        if missing:
            findings.append(_make(
                job, "Recommended HTTP security headers are missing",
                "The observed HTTP response did not include: " + ", ".join(missing) + ". This is a hardening observation, not proof of an exploitable vulnerability.",
                "info", [item["id"]], confidence="high", owasp="A05:2021 Security Misconfiguration",
                remediation="Review the application’s threat model and configure appropriate response headers. Validate compatibility before rollout.",
            ))
        server = headers.get("server", "")
        if server:
            findings.append(_make(
                job, "HTTP Server response header discloses software banner",
                "The response includes a Server header: " + server[:250] + ". The header may expose implementation details; no version-specific vulnerability is inferred.",
                "info", [item["id"]], confidence="high", owasp="A05:2021 Security Misconfiguration", cwe=["CWE-200"],
                impact="Software banner information may help an attacker tailor later research.",
                remediation="Consider removing or generalizing the Server response header where practical.",
            ))
        set_cookie = headers.get("set-cookie", "")
        if set_cookie and ("httponly" not in set_cookie.lower() or "secure" not in set_cookie.lower()):
            missing_flags = [flag for flag in ("HttpOnly", "Secure", "SameSite") if flag.lower() not in set_cookie.lower()]
            findings.append(_make(
                job, "Session cookie attributes need review",
                "A Set-Cookie response was observed without all recommended attributes: " + ", ".join(missing_flags) + ". Cookie purpose and HTTPS deployment context were not independently established.",
                "low", [item["id"]], confidence="medium", owasp="A05:2021 Security Misconfiguration", cwe=["CWE-1004"],
                impact="Missing cookie protections can increase exposure to client-side script access or cross-site request risks.",
                remediation="Set HttpOnly, Secure (on HTTPS), and an appropriate SameSite policy for session cookies.",
            ))

    # FFUF can surface candidate paths. Only parse machine-readable entries and label them potential.
    for item in evidence:
        if item.get("tool") != "ffuf":
            continue
        try:
            raw = json.loads(item["data"])
            result_text = raw.get("output", "")
            result = json.loads(result_text) if result_text.strip().startswith("{") else {}
        except (TypeError, json.JSONDecodeError):
            continue
        for entry in result.get("results", [])[:30]:
            path = str(entry.get("input", {}).get("FUZZ", ""))[:120]
            status = int(entry.get("status", 0) or 0)
            if path.lower() in (".env", ".git", "backup") and status in (200, 206):
                findings.append(_make(
                    job, "Potentially exposed sensitive web path",
                    f"The bounded content-discovery run received HTTP {status} for the candidate path {path!r}. This is unvalidated until manually reviewed.",
                    "medium", [item["id"]], confidence="low", owasp="A05:2021 Security Misconfiguration",
                    impact="If the path exposes configuration, source metadata or backups, sensitive information could be disclosed.",
                    remediation="Review the path directly within the authorized environment and deny public access to sensitive files or backups.",
                ))
    # De-duplicate candidate records by stable fingerprint.
    unique = {f.fingerprint: f for f in findings}
    return list(unique.values())


def collect(job, pinned_ips, evidence, cancel_check=None):
    """Run a bounded Nikto profile only when active scanning was explicitly enabled."""
    if not job["options"].get("active_scan") or job["demo"]:
        return evidence
    from app.security.scope import verify_pinned_resolution
    from app.tools.runner import run_fixed
    from app.tools.http_probe import http_url
    from app.config import get_settings

    cancel_check = cancel_check or (lambda: False)
    web_ips = set()
    for item in evidence:
        if cancel_check():
            return evidence
        if item.get("evidence_type") != "port_scan":
            continue
        try:
            parsed = json.loads(item["data"])
        except (TypeError, json.JSONDecodeError):
            continue
        # The current bounded Nikto profile is deliberately HTTP port 80 only.
        if any(int(service.get("port", 0)) == 80 for service in parsed.get("services", [])):
            for service in parsed.get("services", []):
                if int(service.get("port", 0)) == 80:
                    web_ips.add(service.get("address"))
    for ip in sorted(x for x in web_ips if x):
        if cancel_check():
            break
        verify_pinned_resolution(job["target"], pinned_ips, demo=False)
        result = run_fixed(
            "nikto",
            ["-h", http_url(ip), "-vhost", job["target"], "-nointeractive", "-maxtime", "60", "-timeout", "5", "-Tuning", "123b", "-Format", "txt", "-output", "-"],
            timeout=min(75, get_settings().max_scan_seconds),
            cancel_check=cancel_check,
        )
        evidence.append({
            "source_agent": "vapt", "tool": "nikto", "evidence_type": "vulnerability_scan",
            "summary": f"Nikto bounded web checks for {ip}",
            "data": json.dumps({"available": result.available, "exit_code": result.exit_code, "timed_out": result.timed_out, "cancelled": result.cancelled, "truncated": result.truncated, "output": result.stdout[:20000], "stderr": result.stderr[:2000]}, sort_keys=True),
        })
        if result.cancelled:
            break
    return evidence
