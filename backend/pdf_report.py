"""Creates the downloadable incident report."""
from fpdf import FPDF


def _safe(text) -> str:
    # Built-in PDF fonts support Latin-1 only; links are "defanged" so they are not clickable
    text = str(text).replace("₹", "Rs ").replace("http", "hxxp")
    return text.encode("latin-1", "replace").decode("latin-1")


def make_report(log: dict) -> bytes:
    pdf = FPDF()
    pdf.add_page()

    def line(text, size=11, style="", gap=6):
        pdf.set_font("Helvetica", style, size)
        pdf.multi_cell(0, gap, _safe(text), new_x="LMARGIN", new_y="NEXT")

    result = log["result"]
    line("CyberGuard Incident Report", 18, "B", 10)
    line(f"Report ID: {log['id']}    Time (UTC): {log['created_at']}    Type: {log['kind']}")
    line(f"Risk: {result['label']}  ({result['score']}/100)", 14, "B", 10)
    ai = result["ai_score"] if result["ai_score"] is not None else "not used"
    line(f"Rule score: {result['rule_score']}    AI score: {ai}")

    for title, items in (
        ("Evidence analysed", [log["content"]]),
        ("Rule findings", result["reasons"]),
        ("AI findings", result["ai_reasons"]),
        ("Recommended response", result["playbook"]),
    ):
        if items:
            pdf.ln(3)
            line(title, 13, "B", 8)
            for item in items:
                line(f"- {item}")
    pdf.ln(4)
    line("Automated assessment. Verify before acting on it. In India: helpline 1930, hxxps://cybercrime.gov.in", 9, "I")
    return bytes(pdf.output())
