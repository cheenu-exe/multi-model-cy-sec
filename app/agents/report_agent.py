from pydantic import Field
from app import __version__
from app.agents.base import Advice, AgentSpec, facts
from app.database.models import now


class ReportAdvice(Advice):
    conclusion: str = Field(min_length=1, max_length=600)


SPEC = AgentSpec(
    name="report", role="Report Agent",
    description="Builds an evidence-backed report with executive, technical and remediation sections.",
    system_prompt="You are the PARS report analyst. State scope and limitations clearly. Never overstate scanner evidence or claim that a potential finding is validated.",
    output=ReportAdvice, field="conclusion",
    local="Prioritize confirmed observations, retain evidence references, and document limitations and follow-up actions.",
)


ORDER = ["critical", "high", "medium", "low", "info"]


def build(job, data):
    totals = facts(data)
    counts = {s: totals["severity"].get(s, 0) for s in ORDER}
    statuses = totals["validation_status"]
    findings = sorted(data.findings, key=lambda f: (ORDER.index(f.severity), f.title))
    verified = sum(f.status == "validated" for f in data.findings)
    candidates = sum(f.status == "potential" for f in data.findings)
    conclusion = next((s.output.get("conclusion", "") for s in data.stages if s.agent == "report"), "")
    if not conclusion:
        conclusion = "Review potential findings with the system owner. Treat unvalidated observations as candidates, retain evidence with each decision, and verify remediation with a new assessment."
    return {
        "title": ("[DEMO] " if job["demo"] else "") + "PARS Security Assessment • " + job["target"],
        "generated_at": now(), "tool_version": __version__, "schema_version": "1.0", "demo": job["demo"],
        "executive_summary": f"The assessment recorded {totals['asset_count']} asset(s), {totals['evidence_count']} evidence item(s), and {totals['finding_count']} finding(s). {verified} finding(s) were validated and {candidates} remain potential.",
        "model_commentary": " ".join(s.output.get("summary", "") + " " + s.output.get("conclusion", "") for s in data.stages if s.agent == "report" and s.provider not in ("demo", "offline")),
        "scope": {"target": job["target"], "job_id": job["id"], "active_scan": bool(job["options"].get("active_scan"))},
        "methodology": [
            "Passive DNS resolution and asset registration.",
            "Bounded active reconnaissance executed only when explicitly enabled and requested." if job["options"].get("active_scan") else "Active reconnaissance was disabled; only DNS observations were collected.",
            "Vulnerability candidates were derived from recorded scanner evidence; unsupported CVE and CVSS mappings were omitted.",
            "Read-only validation executed only after operator approval." if job.get("approved") else "No active validation approval was recorded.",
        ],
        "limitations": [
            "Findings are limited to the configured scanner coverage and evidence retained by this assessment.",
            "No exploitation, credential attacks, persistence, destructive testing, or arbitrary shell execution was performed.",
            "Private, loopback and reserved IP ranges require explicit CIDR authorization; DNS is rechecked before scanner subprocesses.",
            "CVE references and CVSS values are omitted unless directly substantiated by evidence.",
            "SQLite hash verification detects accidental or unauthorized content changes but does not protect against an administrator who can rewrite both database content and hashes; use signed exports and off-host backups for stronger assurance.",
        ],
        "status_counts": statuses, "severity_counts": counts,
        "assets": [a.model_dump() for a in data.assets],
        "findings": [f.model_dump() for f in findings],
        "evidence": [e.model_dump() for e in data.evidence],
        "stages": [s.model_dump() for s in data.stages],
        "conclusion": conclusion,
    }
