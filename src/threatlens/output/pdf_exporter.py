"""PDF report export using ReportLab Platypus.

Multi-page professional document:
  Page 1  — Cover page (dark background, severity badge)
  Page 2  — Executive Summary + key metrics
  Page 3+ — IOC table (alternating rows)
  Next    — MITRE ATT&CK heatmap + technique list
  Next    — Detection Rules (YARA + Sigma, Courier)
  Next    — Charts (IOC bar + heatmap)
  Last    — Recommendations

Footer on every content page:
  ThreatLens | Report <id> | Page X of Y | CONFIDENTIAL
"""

from __future__ import annotations

import io
from pathlib import Path
from typing import Optional

from reportlab.lib import colors
from reportlab.lib.colors import HexColor
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm, mm
from reportlab.pdfgen import canvas as rl_canvas
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    HRFlowable,
    Image,
    NextPageTemplate,
    PageBreak,
    PageTemplate,
    Paragraph,
    Preformatted,
    Spacer,
    Table,
    TableStyle,
)

from threatlens.models import ThreatReport

# ── Palette ────────────────────────────────────────────────────────────────────
_C_BG      = HexColor("#0a0e17")
_C_PANEL   = HexColor("#111827")
_C_CYAN    = HexColor("#22d3ee")
_C_TEXT    = HexColor("#e2e8f0")
_C_DIM     = HexColor("#64748b")
_C_WHITE   = colors.white
_C_ALT     = HexColor("#f8f9fa")
_C_TBL_HDR = HexColor("#111827")

_C_SEV = {
    "critical": HexColor("#ef4444"),
    "high":     HexColor("#f97316"),
    "medium":   HexColor("#f59e0b"),
    "low":      HexColor("#3b82f6"),
    "info":     HexColor("#6b7280"),
}

_PAGE_W, _PAGE_H = A4  # 595.28 x 841.89 pt

# ── Styles ─────────────────────────────────────────────────────────────────────
_COVER_TITLE = ParagraphStyle(
    "CoverTitle",
    fontName="Helvetica-Bold",
    fontSize=10,
    textColor=_C_DIM,
    alignment=TA_CENTER,
    spaceAfter=4,
)
_COVER_REPORT = ParagraphStyle(
    "CoverReport",
    fontName="Helvetica-Bold",
    fontSize=22,
    textColor=_C_WHITE,
    alignment=TA_CENTER,
    spaceAfter=16,
    leading=28,
)
_COVER_META = ParagraphStyle(
    "CoverMeta",
    fontName="Helvetica",
    fontSize=9,
    textColor=_C_DIM,
    alignment=TA_CENTER,
    spaceAfter=6,
)
_H1 = ParagraphStyle(
    "H1",
    fontName="Helvetica-Bold",
    fontSize=13,
    textColor=_C_CYAN,
    spaceBefore=14,
    spaceAfter=6,
)
_H2 = ParagraphStyle(
    "H2",
    fontName="Helvetica-Bold",
    fontSize=10,
    textColor=_C_CYAN,
    spaceBefore=10,
    spaceAfter=4,
)
_BODY = ParagraphStyle(
    "Body",
    fontName="Helvetica",
    fontSize=9,
    textColor=colors.black,
    spaceAfter=4,
    leading=13,
)
_MONO = ParagraphStyle(
    "Mono",
    fontName="Courier",
    fontSize=6.5,
    textColor=colors.black,
    spaceAfter=2,
    leading=9,
)
_BULLET = ParagraphStyle(
    "Bullet",
    fontName="Helvetica",
    fontSize=9,
    textColor=colors.black,
    leftIndent=12,
    bulletIndent=0,
    spaceAfter=3,
    leading=13,
)


# ── Two-pass canvas for "Page X of Y" ─────────────────────────────────────────

class _NumberedCanvas(rl_canvas.Canvas):
    """Deferred-save canvas that knows total page count."""

    def __init__(self, *args, report: ThreatReport | None = None, **kwargs):
        rl_canvas.Canvas.__init__(self, *args, **kwargs)
        self._saved_page_states: list[dict] = []
        self._report = report

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._saved_page_states)
        saved = list(self._saved_page_states)
        for i, state in enumerate(saved):
            self.__dict__.update(state)
            page_num = i + 1
            if page_num > 1 and self._report:
                self._draw_footer(page_num, total)
            rl_canvas.Canvas.showPage(self)
        rl_canvas.Canvas.save(self)

    def _draw_footer(self, page_num: int, total: int) -> None:
        r = self._report
        self.saveState()
        self.setFillColor(_C_BG)
        self.rect(0, 0, _PAGE_W, 1.1 * cm, fill=1, stroke=0)
        self.setFillColor(_C_DIM)
        self.setFont("Helvetica", 7)
        txt = f"ThreatLens  |  Report {r.id}  |  Page {page_num} of {total}  |  CONFIDENTIAL"
        self.drawCentredString(_PAGE_W / 2, 0.4 * cm, txt)
        self.restoreState()


# ── Page background callbacks ──────────────────────────────────────────────────

def _draw_cover(canvas: rl_canvas.Canvas, doc, report: ThreatReport) -> None:
    canvas.saveState()
    # Full dark background
    canvas.setFillColor(_C_BG)
    canvas.rect(0, 0, _PAGE_W, _PAGE_H, fill=1, stroke=0)

    # Cyan accent band (at ~62% height)
    band_y = _PAGE_H * 0.62
    canvas.setFillColor(_C_CYAN)
    canvas.rect(0, band_y, _PAGE_W, 3, fill=1, stroke=0)

    # "THREAT INTELLIGENCE REPORT" banner
    canvas.setFillColor(_C_CYAN)
    canvas.setFont("Helvetica-Bold", 11)
    canvas.drawCentredString(_PAGE_W / 2, band_y + 14, "THREAT INTELLIGENCE REPORT")

    # Severity badge
    sev = report.severity.value
    sev_color = _C_SEV.get(sev, _C_DIM)
    badge_w, badge_h = 160, 24
    badge_x = (_PAGE_W - badge_w) / 2
    badge_y = band_y - 55
    canvas.setFillColor(sev_color)
    canvas.roundRect(badge_x, badge_y, badge_w, badge_h, radius=4, fill=1, stroke=0)
    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 11)
    canvas.drawCentredString(_PAGE_W / 2, badge_y + 7, sev.upper())

    # Category below badge
    canvas.setFillColor(_C_DIM)
    canvas.setFont("Helvetica", 9)
    canvas.drawCentredString(_PAGE_W / 2, badge_y - 16,
                             f"Category: {report.category.value.upper()}")

    # Date + source
    ts = report.timestamp.strftime("%Y-%m-%d %H:%M UTC")
    canvas.drawCentredString(_PAGE_W / 2, badge_y - 30,
                             f"Generated: {ts}  |  Source: {report.source}")

    # Report ID small
    canvas.setFont("Helvetica", 8)
    canvas.drawCentredString(_PAGE_W / 2, badge_y - 44,
                             f"Report ID: {report.id}")

    # Footer branding
    canvas.setFillColor(_C_CYAN)
    canvas.setFont("Helvetica-Bold", 8)
    canvas.drawCentredString(_PAGE_W / 2, 1.5 * cm, "Generated by ThreatLens")
    canvas.setFillColor(_C_DIM)
    canvas.setFont("Helvetica", 7)
    canvas.drawCentredString(_PAGE_W / 2, 1.0 * cm,
                             "AI-Powered Threat Intelligence Analyzer")
    canvas.restoreState()


def _draw_content(canvas: rl_canvas.Canvas, doc, report: ThreatReport) -> None:
    canvas.saveState()
    # Header band
    canvas.setFillColor(_C_BG)
    canvas.rect(0, _PAGE_H - 1.3 * cm, _PAGE_W, 1.3 * cm, fill=1, stroke=0)
    # Cyan accent under header
    canvas.setFillColor(_C_CYAN)
    canvas.rect(0, _PAGE_H - 1.3 * cm - 2, _PAGE_W, 2, fill=1, stroke=0)
    # Header text
    canvas.setFillColor(_C_CYAN)
    canvas.setFont("Helvetica-Bold", 8)
    canvas.drawString(1.5 * cm, _PAGE_H - 0.9 * cm, "ThreatLens Threat Intelligence Report")
    canvas.setFillColor(_C_DIM)
    canvas.setFont("Helvetica", 7)
    canvas.drawRightString(_PAGE_W - 1.5 * cm, _PAGE_H - 0.9 * cm, f"#{report.id}")
    canvas.restoreState()


# ── Document builder ───────────────────────────────────────────────────────────

def _make_ioc_table(report: ThreatReport) -> Table:
    col_w = [70, 310, 70]
    data: list[list] = [
        [
            Paragraph("<b>Type</b>", ParagraphStyle("th", fontName="Helvetica-Bold",
                      fontSize=8, textColor=_C_WHITE)),
            Paragraph("<b>Value</b>", ParagraphStyle("th", fontName="Helvetica-Bold",
                      fontSize=8, textColor=_C_WHITE)),
            Paragraph("<b>Conf</b>", ParagraphStyle("th", fontName="Helvetica-Bold",
                      fontSize=8, textColor=_C_WHITE, alignment=TA_CENTER)),
        ]
    ]
    for ioc in report.iocs:
        val = ioc.value[:65] + ("…" if len(ioc.value) > 65 else "")
        data.append([
            Paragraph(ioc.ioc_type.value, _MONO),
            Paragraph(val, _MONO),
            Paragraph(f"{ioc.confidence:.0%}", ParagraphStyle(
                "conf", fontName="Courier", fontSize=6.5, alignment=TA_CENTER)),
        ])

    style = TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), _C_TBL_HDR),
        ("TEXTCOLOR",  (0, 0), (-1, 0), _C_WHITE),
        ("FONTNAME",   (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE",   (0, 0), (-1, 0), 8),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [_C_WHITE, _C_ALT]),
        ("GRID",       (0, 0), (-1, -1), 0.25, HexColor("#d1d5db")),
        ("LEFTPADDING",  (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING",   (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING",(0, 0), (-1, -1), 3),
        ("VALIGN",     (0, 0), (-1, -1), "MIDDLE"),
    ])
    return Table(data, colWidths=col_w, style=style, repeatRows=1)


def _truncate_rule_text(text: str, max_line: int = 100) -> str:
    """Truncate any single line that would overflow the monospace block."""
    lines = []
    for line in text.splitlines():
        if len(line) > max_line:
            lines.append(line[:max_line] + " …")
        else:
            lines.append(line)
    return "\n".join(lines)


def _build_story(report: ThreatReport) -> list:
    story: list = []

    # ── COVER (first page template handles background) ─────────────────────────
    #  Cover content: title block centered vertically above the band
    from functools import partial
    story.append(Spacer(1, _PAGE_H * 0.14))  # push to ~14% from top

    story.append(Paragraph("THREAT INTELLIGENCE REPORT", _COVER_TITLE))
    story.append(Spacer(1, 8))

    # Report title (white on dark)
    title_style = ParagraphStyle(
        "CoverReportTitle",
        fontName="Helvetica-Bold",
        fontSize=18,
        textColor=_C_WHITE,
        alignment=TA_CENTER,
        leading=24,
        spaceAfter=8,
    )
    story.append(Paragraph(report.title, title_style))

    # Switch to content template after cover
    story.append(NextPageTemplate("Content"))
    story.append(PageBreak())

    # ── EXECUTIVE SUMMARY ─────────────────────────────────────────────────────
    story.append(Paragraph("Executive Summary", _H1))
    story.append(HRFlowable(width="100%", thickness=1, color=_C_CYAN, spaceAfter=6))

    if report.summary:
        story.append(Paragraph(report.summary, _BODY))
    else:
        story.append(Paragraph("No executive summary available.", _BODY))

    story.append(Spacer(1, 10))

    # Key metrics table
    metrics_data = [
        ["IOCs Extracted", str(len(report.iocs))],
        ["ATT&CK Techniques", str(len(report.attck_techniques))],
        ["CVEs Referenced", str(len(report.cve_ids))],
        ["Threat Actors", str(len(report.threat_actors))],
        ["Severity", report.severity.value.upper()],
        ["Category", report.category.value],
    ]
    metrics_style = TableStyle([
        ("FONTNAME",  (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTNAME",  (1, 0), (1, -1), "Helvetica"),
        ("FONTSIZE",  (0, 0), (-1, -1), 8),
        ("TEXTCOLOR", (0, 0), (0, -1), _C_CYAN),
        ("TEXTCOLOR", (1, 0), (1, -1), colors.black),
        ("BACKGROUND",(0, 0), (-1, -1), _C_ALT),
        ("GRID",      (0, 0), (-1, -1), 0.25, HexColor("#d1d5db")),
        ("LEFTPADDING",  (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING",   (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING",(0, 0), (-1, -1), 4),
    ])
    story.append(Table(metrics_data, colWidths=[130, 180],
                       style=metrics_style))

    # Threat actors
    if report.threat_actors:
        story.append(Paragraph("Threat Actors", _H2))
        for actor in report.threat_actors:
            aliases = f" (aka {', '.join(actor.aliases)})" if actor.aliases else ""
            country = f" — {actor.country}" if actor.country else ""
            story.append(Paragraph(f"• <b>{actor.name}</b>{aliases}{country}", _BULLET))
            if actor.motivation:
                story.append(Paragraph(f"  Motivation: {actor.motivation}", _BULLET))

    if report.cve_ids:
        story.append(Paragraph("CVE References", _H2))
        story.append(Paragraph("  ".join(report.cve_ids), _BODY))

    # ── IOC TABLE ─────────────────────────────────────────────────────────────
    if report.iocs:
        story.append(PageBreak())
        story.append(Paragraph(f"Indicators of Compromise ({len(report.iocs)})", _H1))
        story.append(HRFlowable(width="100%", thickness=1, color=_C_CYAN, spaceAfter=6))
        story.append(_make_ioc_table(report))

    # ── MITRE ATT&CK ──────────────────────────────────────────────────────────
    if report.attck_techniques:
        story.append(PageBreak())
        story.append(Paragraph(f"MITRE ATT&CK Mapping ({len(report.attck_techniques)} techniques)", _H1))
        story.append(HRFlowable(width="100%", thickness=1, color=_C_CYAN, spaceAfter=6))

        # Embed ATT&CK heatmap
        try:
            from threatlens.output.charts import generate_attck_heatmap
            heatmap_bytes = generate_attck_heatmap(report, white_bg=True)
            img = Image(io.BytesIO(heatmap_bytes))
            max_w = 460
            if img.imageWidth > 0:
                scale = max_w / img.imageWidth
                img.drawWidth  = max_w
                img.drawHeight = img.imageHeight * scale
            story.append(img)
            story.append(Spacer(1, 8))
        except Exception:
            pass

        # Technique list grouped by tactic
        from threatlens.core.attck_mapper import get_tactic_summary
        for tactic, techs in get_tactic_summary(report.attck_techniques).items():
            story.append(Paragraph(tactic, _H2))
            for t in techs:
                story.append(Paragraph(f"• {t}", _BULLET))

    # ── DETECTION RULES ───────────────────────────────────────────────────────
    has_rules = report.yara_rule or report.sigma_rules or report.detection_rules
    if has_rules:
        story.append(PageBreak())
        story.append(Paragraph("Detection Rules", _H1))
        story.append(HRFlowable(width="100%", thickness=1, color=_C_CYAN, spaceAfter=6))

        if report.yara_rule:
            story.append(Paragraph("YARA Rule", _H2))
            yara_text = _truncate_rule_text(report.yara_rule, max_line=95)
            story.append(Preformatted(yara_text, _MONO))
            story.append(Spacer(1, 8))

        if report.sigma_rules:
            story.append(Paragraph(f"Sigma Rules ({len(report.sigma_rules)})", _H2))
            for i, rule in enumerate(report.sigma_rules, 1):
                story.append(Paragraph(f"Rule {i}", ParagraphStyle(
                    "sigma_num", fontName="Helvetica-Bold", fontSize=8,
                    textColor=_C_DIM, spaceAfter=2
                )))
                story.append(Preformatted(
                    _truncate_rule_text(rule, max_line=95), _MONO
                ))
                story.append(Spacer(1, 6))

        if report.detection_rules:
            story.append(Paragraph("Additional Detection Notes", _H2))
            for rule in report.detection_rules:
                story.append(Paragraph(f"• {rule}", _BULLET))

    # ── CHARTS ────────────────────────────────────────────────────────────────
    story.append(PageBreak())
    story.append(Paragraph("Visual Analysis", _H1))
    story.append(HRFlowable(width="100%", thickness=1, color=_C_CYAN, spaceAfter=6))

    try:
        from threatlens.output.charts import generate_ioc_bar_chart

        if report.iocs:
            story.append(Paragraph("IOC Type Distribution", _H2))
            bar_bytes = generate_ioc_bar_chart(report, white_bg=True)
            bar_img   = Image(io.BytesIO(bar_bytes))
            max_w = 420
            if bar_img.imageWidth > 0:
                scale = max_w / bar_img.imageWidth
                bar_img.drawWidth  = max_w
                bar_img.drawHeight = bar_img.imageHeight * scale
            story.append(bar_img)
    except Exception:
        pass

    # ── RECOMMENDATIONS ───────────────────────────────────────────────────────
    if report.recommendations:
        story.append(PageBreak())
        story.append(Paragraph("Recommendations", _H1))
        story.append(HRFlowable(width="100%", thickness=1, color=_C_CYAN, spaceAfter=6))
        for i, rec in enumerate(report.recommendations, 1):
            story.append(Paragraph(f"{i}.  {rec}", _BULLET))

        if report.affected_products:
            story.append(Paragraph("Affected Products", _H2))
            for p in report.affected_products:
                story.append(Paragraph(f"• {p}", _BULLET))

    return story


def generate_pdf(
    report: ThreatReport,
    output_path: Optional[str | Path] = None,
    include_charts: bool = True,
) -> bytes:
    """Render a ThreatReport to PDF.

    Args:
        report: The ThreatReport to render.
        output_path: Optional file path to save to. If None, returns bytes.
        include_charts: Embed matplotlib charts (default True).

    Returns:
        PDF as raw bytes (always).  Also writes to *output_path* if given.
    """
    from functools import partial

    buf = io.BytesIO()

    # ── Page templates ──────────────────────────────────────────────────────
    cover_frame = Frame(
        1.5 * cm, 1.5 * cm,
        _PAGE_W - 3 * cm, _PAGE_H - 3 * cm,
        id="cover_frame",
    )
    content_frame = Frame(
        1.5 * cm, 2.0 * cm,
        _PAGE_W - 3 * cm, _PAGE_H - 3.8 * cm,
        id="content_frame",
    )

    cover_tmpl = PageTemplate(
        id="Cover",
        frames=[cover_frame],
        onPage=partial(_draw_cover, report=report),
    )
    content_tmpl = PageTemplate(
        id="Content",
        frames=[content_frame],
        onPage=partial(_draw_content, report=report),
    )

    doc = BaseDocTemplate(
        buf,
        pagesize=A4,
        pageTemplates=[cover_tmpl, content_tmpl],
        title=report.title,
        author="ThreatLens",
        subject=f"Threat Intelligence Report — {report.id}",
    )

    # ── Build & render ──────────────────────────────────────────────────────
    from functools import partial as fp
    canvasmaker = fp(_NumberedCanvas, report=report)

    story = _build_story(report)
    doc.build(story, canvasmaker=canvasmaker)

    pdf_bytes = buf.getvalue()

    if output_path is not None:
        Path(output_path).write_bytes(pdf_bytes)

    return pdf_bytes
