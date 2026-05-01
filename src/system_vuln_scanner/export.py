"""Export utilities for scan results (CSV, SARIF)."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from typing import Any

from .models import Finding, ScanResult, Severity

try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import LETTER
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import inch
    from reportlab.platypus import (
        PageBreak,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False


def export_pdf(scan: ScanResult) -> bytes:
    """Export scan results to a professional PDF report."""
    if not REPORTLAB_AVAILABLE:
        return b"Error: reportlab library not installed."

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=LETTER,
        rightMargin=72,
        leftMargin=72,
        topMargin=72,
        bottomMargin=72,
    )
    styles = getSampleStyleSheet()

    # Custom styles
    title_style = styles["Heading1"]
    subtitle_style = styles["Heading2"]
    body_style = styles["BodyText"]

    severity_colors = {
        Severity.CRITICAL: colors.red,
        Severity.HIGH: colors.orange,
        Severity.MEDIUM: colors.yellow,
        Severity.LOW: colors.green,
        Severity.INFO: colors.blue,
    }

    elements = []

    # Title Page
    elements.append(Paragraph("Security Assessment Report", title_style))
    elements.append(Spacer(1, 0.2 * inch))
    elements.append(Paragraph(f"Host: {scan.host}", subtitle_style))
    elements.append(
        Paragraph(f"Date: {scan.created_at or datetime.now().isoformat()}", body_style)
    )
    elements.append(Paragraph(f"Template: {scan.template_id}", body_style))
    elements.append(Spacer(1, 0.5 * inch))

    # Executive Summary Table
    elements.append(Paragraph("Executive Summary", subtitle_style))
    summary_data = [["Severity", "Count"]]
    for sev in [
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.LOW,
        Severity.INFO,
    ]:
        count = scan.summary.by_severity.get(sev.value, 0)
        summary_data.append([sev.value.capitalize(), str(count)])

    summary_table = Table(summary_data, colWidths=[2 * inch, 1 * inch])
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.grey),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("BOTTOMPADDING", (0, 0), (-1, 0), 12),
                ("GRID", (0, 0), (-1, -1), 1, colors.black),
            ]
        )
    )
    elements.append(summary_table)
    elements.append(PageBreak())

    # Detailed Findings
    elements.append(Paragraph("Detailed Findings", subtitle_style))
    elements.append(Spacer(1, 0.2 * inch))

    # Sort findings by severity
    severity_order = {
        s: i
        for i, s in enumerate(
            [
                Severity.CRITICAL,
                Severity.HIGH,
                Severity.MEDIUM,
                Severity.LOW,
                Severity.INFO,
            ]
        )
    }
    sorted_findings = sorted(
        scan.findings, key=lambda f: severity_order.get(f.severity, 99)
    )

    for f in sorted_findings:
        # Finding Header
        sev_color = severity_colors.get(f.severity, colors.black)
        header_text = f"[{f.severity.value.upper()}] {f.title}"
        elements.append(
            Paragraph(
                header_text,
                ParagraphStyle(
                    name="FindingHeader", parent=styles["Heading3"], textColor=sev_color
                ),
            )
        )

        # Details Table
        details = [
            ["ID", f.id, "Plugin ID", str(f.plugin_id)],
            ["Category", f.category, "Family", f.plugin_family],
            [
                "CVSS Est.",
                str(f.cvss_base_estimate),
                "CVEs",
                ", ".join(f.cve_ids) if f.cve_ids else "None",
            ],
        ]
        t = Table(details, colWidths=[1 * inch, 2 * inch, 1 * inch, 2 * inch])
        t.setStyle(
            TableStyle(
                [
                    ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                    ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                ]
            )
        )
        elements.append(t)

        elements.append(Spacer(1, 0.1 * inch))
        elements.append(Paragraph(f"<b>Description:</b> {f.description}", body_style))
        elements.append(Paragraph(f"<b>Remediation:</b> {f.remediation}", body_style))

        if f.evidence:
            evidence_str = json.dumps(f.evidence, indent=2)
            elements.append(Paragraph("<b>Evidence:</b>", body_style))
            elements.append(
                Paragraph(
                    f"<font face='Courier' size='8'>{evidence_str}</font>", body_style
                )
            )

        elements.append(Spacer(1, 0.3 * inch))

    doc.build(elements)
    pdf_data = buffer.getvalue()
    buffer.close()
    return pdf_data


def export_csv(scan: ScanResult) -> str:
    """Export scan results to CSV format (Excel-compatible)."""
    output = io.StringIO()
    writer = csv.writer(output)

    # Header
    writer.writerow(
        [
            "Plugin ID",
            "Severity",
            "Title",
            "Category",
            "Family",
            "CVSS (Est.)",
            "CVE IDs",
            "Description",
            "Remediation",
            "Evidence",
        ]
    )

    # Rows
    for f in scan.findings:
        cve_ids = ",".join(f.cve_ids) if f.cve_ids else ""
        evidence = json.dumps(f.evidence, separators=(",", ":")) if f.evidence else ""
        writer.writerow(
            [
                f.plugin_id,
                f.severity.value,
                f.title,
                f.category,
                f.plugin_family,
                f.cvss_base_estimate,
                cve_ids,
                f.description,
                f.remediation,
                evidence,
            ]
        )

    return output.getvalue()


def export_sarif(scan: ScanResult) -> dict[str, Any]:
    """Export scan results to SARIF 2.1.0 format (GitHub Security tab)."""
    now = datetime.now(timezone.utc).isoformat()

    # Map severity to SARIF level
    _sev_map = {
        Severity.CRITICAL: "error",
        Severity.HIGH: "error",
        Severity.MEDIUM: "warning",
        Severity.LOW: "note",
        Severity.INFO: "note",
    }

    results = []
    for f in scan.findings:
        # Build message
        message = f.description or f.title

        # Build locations (using evidence if available)
        locations = []
        if f.evidence:
            host = f.evidence.get("host", "localhost")
            port = f.evidence.get("port")
            if port:
                uri = f"network://{host}:{port}"
            else:
                uri = f"file://{host}"
        else:
            uri = f"file://{scan.host}"

        location = {
            "physicalLocation": {
                "artifactLocation": {
                    "uri": uri,
                },
            },
        }
        locations.append(location)

        # Build rule (finding metadata)
        rule_id = f.id
        short_desc = f.title[:100] if f.title else f.id

        result = {
            "ruleId": rule_id,
            "level": _sev_map.get(f.severity, "warning"),
            "message": {
                "text": message,
            },
            "locations": locations,
            "properties": {
                "severity": f.severity.value,
                "category": f.category,
                "plugin_id": f.plugin_id,
                "cvss_estimate": f.cvss_base_estimate,
            },
        }

        # Add CVE IDs if available
        if f.cve_ids:
            result["properties"]["cve_ids"] = f.cve_ids
            result["properties"]["cve_links"] = [
                f"https://nvd.nist.gov/vuln/detail/{cve}" for cve in f.cve_ids
            ]

        results.append(result)

    # Build SARIF structure
    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "system-vuln-scanner",
                        "version": "0.2.0",
                        "informationUri": "https://github.com/system-vuln-scanner",
                        "rules": [
                            {
                                "id": f.id,
                                "shortDescription": {"text": f.title[:100]},
                                "defaultConfiguration": {
                                    "level": _sev_map.get(f.severity, "warning"),
                                },
                            }
                            for f in scan.findings
                        ],
                    },
                },
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "endTimeUtc": now,
                        "properties": {
                            "host": scan.host,
                            "template": scan.template_id,
                            "scan_duration_ms": scan.scan_duration_ms,
                        },
                    },
                ],
            },
        ],
    }

    return sarif


def export_json(scan: ScanResult) -> str:
    """Export scan results to JSON (pretty-printed)."""
    return scan.model_dump_json(indent=2)
