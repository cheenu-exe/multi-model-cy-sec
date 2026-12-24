"""Compact, paginated report with a local font when available."""

from pathlib import Path

from fpdf import FPDF


class Report(FPDF):
    def header(self):
        self.set_font("Helvetica", "B", 9)
        self.set_text_color(14, 94, 98)
        self.cell(
            0,
            7,
            "PARS     /     SECURITY ASSESSMENT" + ("     /     DEMO" if self.demo else ""),
            new_x="LMARGIN",
            new_y="NEXT",
        )
        self.set_draw_color(175, 196, 205)
        self.line(16, 18, 194, 18)
        self.ln(5)

    def footer(self):
        self.set_y(-14)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(80, 102, 112)
        self.cell(
            0,
            6,
            "Private   /   "
            + self.stamp
            + "                                      Page "
            + str(self.page_no()),
        )


def render(r):
    pdf = Report()
    pdf.demo = r["demo"]
    pdf.stamp = r["generated_at"][:19]
    pdf.set_margins(16, 9, 16)
    pdf.set_auto_page_break(True, margin=19)
    root = Path("/usr/share/fonts/truetype/dejavu")
    unicode_ok = all((root / f"DejaVuSans{suffix}.ttf").is_file() for suffix in ("", "-Bold"))
    if unicode_ok:
        for style, suffix in [("", ""), ("B", "-Bold")]:
            pdf.add_font("DejaVu", style, str(root / f"DejaVuSans{suffix}.ttf"))
    pdf.add_page()

    def line(value, size=9, bold=False):
        text = str(value)
        if not unicode_ok:
            text = text.encode("latin-1", "replace").decode("latin-1")
        pdf.set_text_color(*((14, 94, 98) if bold else (25, 46, 66)))
        pdf.set_font("DejaVu" if unicode_ok else "Helvetica", "B" if bold else "", size)
        pdf.multi_cell(0, size * 0.53 + 0.5, text, new_x="LMARGIN", new_y="NEXT", wrapmode="WORD")

    def section(title):
        if pdf.will_page_break(25):
            pdf.add_page()
        pdf.ln(3)
        line(title, 12, True)

    line(r["title"], 17, True)
    if r["demo"]:
        line("Synthetic demonstration records only.", 10, True)
    section("Executive summary")
    line(r["executive_summary"])
    if r["model_commentary"]:
        line("Model commentary for review • " + r["model_commentary"])
    for name, items in [
        ("Scope", [f"{k}  /  {v}" for k, v in r["scope"].items()]),
        ("Methodology", r["methodology"]),
        ("Limitations", r["limitations"]),
        ("Asset inventory", [a["value"] for a in r["assets"]]),
        (
            "Reported dispositions",
            ["     ".join(f"{k}  {v}" for k, v in r.get("status_counts", {}).items())],
        ),
        ("Severity", ["     ".join(f"{k}  {v}" for k, v in r["severity_counts"].items())]),
    ]:
        if any(items):
            section(name)
            for item in items:
                line(item)
    for i, f in enumerate(r["findings"], 1):
        section(f"{i:02}   {f['title']}")
        line(
            "   /   ".join(
                [f["severity"].upper(), f["status"], "Confidence " + f["confidence"], f["asset"]]
            ),
            9,
            True,
        )
        for k in (
            "description",
            "impact",
            "business_impact",
            "remediation",
            "false_positive_notes",
            "cvss_vector",
            "cvss_score",
            "owasp",
            "cwe",
            "cves",
            "evidence_ids",
        ):
            v = f.get(k)
            if v:
                line(
                    ("Evidence IDs" if k == "evidence_ids" else k.replace("_", " ").capitalize())
                    + "   /   "
                    + (", ".join(v) if isinstance(v, list) else str(v))
                )
    section("Evidence")
    for item in r["evidence"]:
        line(item["id"] + "   /   " + item["tool"], 9, True)
        if item.get("output_reference") and item["output_reference"] != item["id"]:
            line(item["output_reference"])
        line(item["summary"])
        line(item["data"])
    section("Conclusion")
    line(r["conclusion"])
    return bytes(pdf.output())
