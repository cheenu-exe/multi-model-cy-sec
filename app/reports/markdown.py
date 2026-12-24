"""Markdown rendering. Target-controlled text is escaped or fenced."""

import re


def esc(value) -> str:
    text = str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(r"([\\`*_\[\]|#])", r"\\\1", " ".join(text.split()))


def render(r: dict) -> str:
    out = [f"# {esc(r['title'])}", "", f"Generated {r['generated_at']}", ""]
    if r["demo"]:
        out += ["> **DEMO DATA. All records are synthetic.**", ""]
    out += ["## Executive summary", "", esc(r["executive_summary"]), ""]
    if r["model_commentary"]:
        out += [
            "*Model-generated commentary (verify against the findings):* " + esc(r["model_commentary"]),
            "",
        ]
    out += ["## Scope", ""] + [f"- {k}: {esc(v)}" for k, v in r["scope"].items()]
    out += ["", "## Methodology", ""] + [f"- {esc(m)}" for m in r["methodology"]]
    out += ["", "## Limitations", ""] + (
        [f"- {esc(x)}" for x in r["limitations"]] or ["- None recorded"]
    )
    out += ["", "## Asset inventory", ""] + (
        [f"- {a['type']}: {esc(a['value'])}" for a in r["assets"]] or ["- None"]
    )
    if r.get("status_counts"):
        out += ["", "## Reported dispositions", ""] + [
            f"- {esc(k)}: {v}" for k, v in r["status_counts"].items()
        ]
    out += ["", "## Severity", "", "| Severity | Count |", "|---|---|"]
    out += [f"| {k} | {v} |" for k, v in r["severity_counts"].items()]
    out += ["", "## Findings", ""]
    for f in r["findings"] or []:
        out += [
            f"### {esc(f['title'])}",
            "",
            f"- Severity: {f['severity']}"
            + (f" (CVSS {f['cvss_score']} {f['cvss_vector']})" if f.get("cvss_vector") else ""),
            f"- Status: {f['status']} | Confidence: {f['confidence']}",
            f"- Asset: {esc(f['asset'])}",
            f"- Evidence: {', '.join(f['evidence_ids'])}",
        ]
        for label, key in (
            ("OWASP", "owasp"),
            ("CWE", "cwe"),
            ("CVE", "cves"),
            ("Description", "description"),
            ("Impact", "impact"),
            ("Business impact", "business_impact"),
            ("Remediation", "remediation"),
            ("False-positive notes", "false_positive_notes"),
        ):
            if value := f.get(key):
                out.append(f"- {label}: {esc(', '.join(value) if isinstance(value, list) else value)}")
        out.append("")
    if not r["findings"]:
        out += ["No findings were recorded.", ""]
    out += ["## Evidence", ""]
    for e in r["evidence"]:
        out += [
            f"### {e['id']} ({e['tool']})",
            "",
            esc(e["summary"]),
            "",
            esc(e.get("output_reference", "")),
            "",
            "    " + "\n    ".join(e["data"].splitlines()),
            "",
        ]
    out += ["## Technical conclusion", "", esc(r["conclusion"]), ""]
    return "\n".join(out)
