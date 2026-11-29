"""Turns a case report (from case_report.py) into a PDF with ReportLab.

ReportLab reads `<b>`-style tags inside Paragraph text, so every value from
the database goes through `escape()` first. A title like "<script>" is then
printed as text instead of breaking the PDF.
"""

from datetime import datetime
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

BORDER = colors.HexColor("#c9d1d9")
HEADER_BG = colors.HexColor("#eef2f5")
MUTED = colors.HexColor("#57606a")

_styles = getSampleStyleSheet()
TITLE = ParagraphStyle("ReportTitle", parent=_styles["Title"], alignment=0, fontSize=18)
HEADING = ParagraphStyle("Heading", parent=_styles["Heading2"], spaceBefore=10)
SUBHEADING = ParagraphStyle("Subheading", parent=_styles["Heading3"], spaceBefore=8)
BODY = ParagraphStyle("Body", parent=_styles["BodyText"], fontSize=9, leading=12)
SMALL = ParagraphStyle("Small", parent=BODY, fontSize=8, leading=10, textColor=MUTED)
MONO = ParagraphStyle("Mono", parent=BODY, fontName="Courier", fontSize=7.5, leading=9.5)


def render_case_report_pdf(report: dict) -> bytes:
    case = report["case"]
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title=f"{case['case_number']} case report",
        author="ChainTrace",
    )

    story = [
        Paragraph(f"Case report: {_text(case['case_number'])}", TITLE),
        Paragraph(
            f"Generated {_when(report['generated_at'])} by {_text(report['generated_by'])}",
            SMALL,
        ),
        Spacer(1, 6),
        Paragraph("Case", HEADING),
        _details(
            [
                ("Title", case["title"]),
                ("Description", case["description"] or "No description"),
                ("Created by", case["created_by"]),
                ("Created at", _when(case["created_at"])),
            ]
        ),
        Paragraph("Chain head at export", HEADING),
        Paragraph(
            "Keep this value somewhere off the server. A later verification "
            "proves the chain still contains this block with this hash.",
            SMALL,
        ),
        Spacer(1, 4),
        _details(
            [
                ("Head block", str(report["chain_head"]["head_index"])),
                ("Head hash", report["chain_head"]["head_hash"]),
            ],
            mono_rows={1},
        ),
        Paragraph("Last case verification", HEADING),
        _verification(report["last_verification"]),
        Paragraph(f"Evidence ({len(report['evidence'])})", HEADING),
    ]

    if not report["evidence"]:
        story.append(Paragraph("No evidence has been registered in this case.", BODY))
    for item in report["evidence"]:
        story += _evidence(item)

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buffer.getvalue()


def _evidence(item: dict) -> list:
    details = _details(
        [
            ("SHA-256", item["sha256"]),
            ("Type", item["mime_type"]),
            ("Size", f"{item['size_bytes']:,} bytes"),
            ("Registered", f"{_when(item['registered_at'])} by {item['registered_by']}"),
            ("Current custodian", item["current_custodian"]),
        ],
        mono_rows={0},
    )
    rows = [["Block", "Time", "Event", "By", "Details"]]
    for entry in item["custody_history"]:
        details_text = ""
        if entry["event"] == "TRANSFER":
            details_text = f"{entry['from']} to {entry['to']}: {entry['reason']}"
        rows.append(
            [
                Paragraph(str(entry["block_index"]), BODY),
                Paragraph(_text(_when(entry["timestamp"])), BODY),
                Paragraph(_text(entry["event_name"]), BODY),
                Paragraph(_text(entry["actor"]), BODY),
                Paragraph(_text(details_text), BODY),
            ]
        )
    history = Table(rows, colWidths=[14 * mm, 44 * mm, 30 * mm, 28 * mm, None], repeatRows=1)
    history.setStyle(_table_style(header=True))
    # One evidence item stays on one page when it fits.
    return [
        KeepTogether(
            [
                Paragraph(_text(item["original_filename"]), SUBHEADING),
                details,
                Spacer(1, 4),
                history,
            ]
        ),
        Spacer(1, 6),
    ]


def _verification(last: dict | None):
    if last is None:
        return Paragraph("This case has not been verified yet.", BODY)
    return _details(
        [
            ("Result", last["status"]),
            ("Run at", _when(last["run_at"])),
            ("Head then", f"block {last['head_index']}: {last['head_hash']}"),
        ],
        mono_rows={2},
    )


def _details(pairs: list[tuple[str, str | None]], mono_rows: set[int] = frozenset()) -> Table:
    """A two-column label / value table."""
    rows = [
        [
            Paragraph(_text(label), SMALL),
            Paragraph(_text(value), MONO if i in mono_rows else BODY),
        ]
        for i, (label, value) in enumerate(pairs)
    ]
    table = Table(rows, colWidths=[38 * mm, None])
    table.setStyle(_table_style(header=False))
    return table


def _table_style(header: bool) -> TableStyle:
    commands = [
        ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]
    if header:
        commands += [
            ("BACKGROUND", (0, 0), (-1, 0), HEADER_BG),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, 0), 8),
        ]
    else:
        commands.append(("BACKGROUND", (0, 0), (0, -1), HEADER_BG))
    return TableStyle(commands)


def _footer(canvas, doc) -> None:
    canvas.saveState()
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(MUTED)
    canvas.drawString(18 * mm, 10 * mm, "ChainTrace case report")
    canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def _when(timestamp: str | None) -> str:
    """'2026-11-25T09:20:00.000Z' -> '25 Nov 2026, 09:20 UTC'."""
    if not timestamp:
        return ""
    try:
        moment = datetime.fromisoformat(timestamp)
    except ValueError:
        return timestamp
    return moment.strftime("%d %b %Y, %H:%M UTC")


def _text(value) -> str:
    return escape("" if value is None else str(value))
