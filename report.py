import io
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle


def generate_pdf_report(scan_info: dict, findings: list[dict]) -> io.BytesIO:
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter, rightMargin=40, leftMargin=40, topMargin=40, bottomMargin=40)
    styles = getSampleStyleSheet()
    elements = []

    # Title
    elements.append(Paragraph("Web Application VAPT Report", styles["Title"]))
    elements.append(Spacer(1, 10))

    # Scan Metadata
    elements.append(Paragraph(f"<b>Target URL:</b> {scan_info['target_url']}", styles["Normal"]))
    elements.append(Paragraph(f"<b>Scan Date:</b> {scan_info['created_at']}", styles["Normal"]))
    elements.append(Paragraph(f"<b>Total Findings:</b> {len(findings)}", styles["Normal"]))
    elements.append(Spacer(1, 15))

    # Summary Counts Table
    counts = {"High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in findings:
        if f["severity"] in counts:
            counts[f["severity"]] += 1

    summary_data = [
        ["Severity", "Count"],
        ["High", counts["High"]],
        ["Medium", counts["Medium"]],
        ["Low", counts["Low"]],
        ["Info", counts["Info"]],
    ]
    summary_table = Table(summary_data, colWidths=[150, 80])
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#212529")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
    ]))
    elements.append(summary_table)
    elements.append(Spacer(1, 20))

    # Detailed Findings
    elements.append(Paragraph("Detailed Findings", styles["Heading2"]))
    elements.append(Spacer(1, 8))

    if not findings:
        elements.append(Paragraph("No passive security issues were detected.", styles["Normal"]))
    else:
        for i, f in enumerate(findings, start=1):
            elements.append(Paragraph(
                f"<b>{i}. [{f['severity']} | CVSS {f['cvss']}] {f['title']}</b> ({f['category']})",
                styles["Heading3"]
            ))
            elements.append(Paragraph(f"<b>Evidence:</b> {f['evidence']}", styles["Normal"]))
            elements.append(Paragraph(f"<b>Remediation:</b> {f['remediation']}", styles["Normal"]))
            elements.append(Spacer(1, 10))

    doc.build(elements)
    buffer.seek(0)
    return buffer   