"""Self-contained HTML report. Every dynamic value is HTML-escaped."""

from html import escape


def render(r: dict) -> str:
    e = lambda v: escape(", ".join(v) if isinstance(v, list) else str(v), quote=True)
    ul = lambda items: "<ul>" + "".join(f"<li>{e(i)}</li>" for i in items or ["None recorded"]) + "</ul>"
    parts = [
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>",
        "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        f"<title>{e(r['title'])}</title><style>body{{font:15px/1.5 system-ui;max-width:860px;margin:2em auto;"
        "padding:0 1em;overflow-wrap:anywhere;color:#132f41}h1,h2{color:#135d63}pre{white-space:pre-wrap;word-break:break-all;background:#f4f4f4;padding:8px}"
        "td,th{border:1px solid #ccc;padding:4px 10px}table{border-collapse:collapse}</style></head><body>",
        f"<h1>{e(r['title'])}</h1><p>Generated {e(r['generated_at'])}</p>",
        "<p><strong>DEMO DATA. All records are synthetic.</strong></p>" if r["demo"] else "",
        f"<h2>Executive summary</h2><p>{e(r['executive_summary'])}</p>",
        f"<p><em>Model-generated commentary:</em> {e(r['model_commentary'])}</p>"
        if r["model_commentary"]
        else "",
        "<h2>Scope</h2>",
        ul([f"{k}: {v}" for k, v in r["scope"].items()]),
        "<h2>Methodology</h2>",
        ul(r["methodology"]),
        "<h2>Limitations</h2>",
        ul(r["limitations"]),
        "<h2>Asset inventory</h2>",
        ul([f"{a['type']}: {a['value']}" for a in r["assets"]]),
        "<h2>Severity</h2><table>",
        "".join(f"<tr><th>{e(k)}</th><td>{e(v)}</td></tr>" for k, v in r["severity_counts"].items()),
        "</table>",
        "<h2>Reported dispositions</h2>" + ul([f"{k}: {v}" for k, v in r["status_counts"].items()])
        if r.get("status_counts")
        else "",
        "<h2>Findings</h2>",
    ]
    for f in r["findings"]:
        rows = [
            (
                "Severity",
                f"{f['severity']}"
                + (f" (CVSS {f['cvss_score']} {f['cvss_vector']})" if f.get("cvss_vector") else ""),
            ),
            ("Status", f"{f['status']}, confidence {f['confidence']}"),
            ("Asset", f["asset"]),
            ("Evidence", f["evidence_ids"]),
            ("OWASP", f["owasp"]),
            ("CWE", f["cwe"]),
            ("CVE", f["cves"]),
            ("Description", f["description"]),
            ("Impact", f["impact"]),
            ("Business impact", f["business_impact"]),
            ("Remediation", f["remediation"]),
            ("False-positive notes", f["false_positive_notes"]),
        ]
        parts.append(
            f"<h3>{e(f['title'])}</h3>"
            + ul([f"{k}: {', '.join(v) if isinstance(v, list) else v}" for k, v in rows if v])
        )
    if not r["findings"]:
        parts.append("<p>No findings were recorded.</p>")
    parts.append("<h2>Evidence</h2>")
    parts += [
        f"<h3>{e(x['id'])} ({e(x['tool'])})</h3><p>{e(x['summary'])}</p><p>{e(x.get('output_reference', ''))}</p><pre>{e(x['data'])}</pre>"
        for x in r["evidence"]
    ]
    parts.append(f"<h2>Technical conclusion</h2><p>{e(r['conclusion'])}</p></body></html>")
    return "".join(parts)
