"""DOCX report export using python-docx.

Structure:
  - Title page with report metadata
  - Table of Contents (Word heading styles)
  - Executive Summary (Heading 1)
  - Threat Actors (Heading 2, if present)
  - Indicators of Compromise (Heading 1) — formatted table
  - MITRE ATT&CK Mapping (Heading 1) — grouped by tactic + heatmap chart
  - Detection Rules (Heading 1) — YARA + Sigma in code blocks
  - Charts — IOC bar chart embedded as image
  - Recommendations (Heading 1) — numbered list

Headers/footers include report ID and page numbers.
"""

from __future__ import annotations

import io
from pathlib import Path
from typing import Optional

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor

from threatlens.models import ThreatReport

# ── Palette ────────────────────────────────────────────────────────────────────
_CYAN   = RGBColor(0x22, 0xD3, 0xEE)
_RED    = RGBColor(0xEF, 0x44, 0x44)
_ORANGE = RGBColor(0xF9, 0x73, 0x16)
_YELLOW = RGBColor(0xF5, 0x9E, 0x0B)
_BLUE   = RGBColor(0x3B, 0x82, 0xF6)
_GRAY   = RGBColor(0x6B, 0x72, 0x80)
_BLACK  = RGBColor(0x00, 0x00, 0x00)
_WHITE  = RGBColor(0xFF, 0xFF, 0xFF)

_SEV_COLORS = {
    "critical": _RED,
    "high":     _ORANGE,
    "medium":   _YELLOW,
    "low":      _BLUE,
    "info":     _GRAY,
}


# ── XML helpers ────────────────────────────────────────────────────────────────

def _set_cell_bg(cell, hex_color: str) -> None:
    tc   = cell._tc
    tcPr = tc.get_or_add_tcPr()
    shd  = OxmlElement("w:shd")
    shd.set(qn("w:val"),   "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"),  hex_color)
    tcPr.append(shd)


def _add_page_numbers(section) -> None:
    """Add 'Page X of Y' to the footer."""
    footer = section.footer
    para   = footer.paragraphs[0] if footer.paragraphs else footer.add_paragraph()
    para.alignment = WD_ALIGN_PARAGRAPH.CENTER
    para.clear()

    run = para.add_run("Page ")
    run.font.size = Pt(8)
    run.font.color.rgb = _GRAY

    # PAGE field
    fld_char = OxmlElement("w:fldChar")
    fld_char.set(qn("w:fldCharType"), "begin")
    run._r.append(fld_char)

    instr = OxmlElement("w:instrText")
    instr.text = " PAGE "
    run._r.append(instr)

    fld_char2 = OxmlElement("w:fldChar")
    fld_char2.set(qn("w:fldCharType"), "end")
    run._r.append(fld_char2)

    run2 = para.add_run(" of ")
    run2.font.size = Pt(8)
    run2.font.color.rgb = _GRAY

    # NUMPAGES field
    fld_char3 = OxmlElement("w:fldChar")
    fld_char3.set(qn("w:fldCharType"), "begin")
    run2._r.append(fld_char3)

    instr2 = OxmlElement("w:instrText")
    instr2.text = " NUMPAGES "
    run2._r.append(instr2)

    fld_char4 = OxmlElement("w:fldChar")
    fld_char4.set(qn("w:fldCharType"), "end")
    run2._r.append(fld_char4)


def _add_header_text(section, report: ThreatReport) -> None:
    """Add 'ThreatLens | Report <id>' to the header."""
    header = section.header
    para   = header.paragraphs[0] if header.paragraphs else header.add_paragraph()
    para.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    para.clear()

    run = para.add_run(f"ThreatLens  |  Report #{report.id}")
    run.font.size      = Pt(7)
    run.font.color.rgb = _GRAY
    run.font.italic    = True


# ── Style helpers ──────────────────────────────────────────────────────────────

def _heading(doc: Document, text: str, level: int = 1) -> None:
    p = doc.add_heading(text, level=level)
    for run in p.runs:
        run.font.color.rgb = _CYAN
        run.font.bold      = True


def _colored_run(para, text: str, color: RGBColor,
                 bold: bool = False, size: int = 9) -> None:
    run = para.add_run(text)
    run.font.color.rgb = color
    run.font.bold      = bold
    run.font.size      = Pt(size)


def _code_block(doc: Document, text: str) -> None:
    """Add preformatted text as a paragraph with Courier New 7.5pt."""
    para = doc.add_paragraph()
    para.paragraph_format.space_before = Pt(2)
    para.paragraph_format.space_after  = Pt(2)
    run = para.add_run(text)
    run.font.name = "Courier New"
    run.font.size = Pt(7.5)


def _ioc_table(doc: Document, report: ThreatReport) -> None:
    table = doc.add_table(rows=1, cols=3)
    table.style = "Table Grid"
    hdr_cells    = table.rows[0].cells

    for cell, label in zip(hdr_cells, ["Type", "Value", "Confidence"]):
        cell.text = label
        for run in cell.paragraphs[0].runs:
            run.font.bold      = True
            run.font.size      = Pt(8)
            run.font.color.rgb = _CYAN
        _set_cell_bg(cell, "111827")

    for i, ioc in enumerate(report.iocs):
        row   = table.add_row()
        cells = row.cells

        cells[0].text = ioc.ioc_type.value
        cells[1].text = ioc.value[:80] + ("…" if len(ioc.value) > 80 else "")
        cells[2].text = f"{ioc.confidence:.0%}"

        bg = "F8F9FA" if i % 2 == 0 else "FFFFFF"
        for cell in cells:
            _set_cell_bg(cell, bg)
            for run in cell.paragraphs[0].runs:
                run.font.size = Pt(8)


# ── Main generator ─────────────────────────────────────────────────────────────

def generate_docx(
    report: ThreatReport,
    output_path: Optional[str | Path] = None,
    include_charts: bool = True,
) -> bytes:
    """Render a ThreatReport to a DOCX document.

    Args:
        report: The ThreatReport to render.
        output_path: Optional file path to save to. If None, returns bytes.
        include_charts: Embed matplotlib charts (default True).

    Returns:
        DOCX as raw bytes (always).  Also writes to *output_path* if given.
    """
    doc = Document()

    # ── Page margins ──
    for section in doc.sections:
        section.top_margin    = Inches(1.0)
        section.bottom_margin = Inches(1.0)
        section.left_margin   = Inches(1.0)
        section.right_margin  = Inches(1.0)
        _add_header_text(section, report)
        _add_page_numbers(section)

    # ── Title page ────────────────────────────────────────────────────────────
    title_para = doc.add_paragraph()
    title_para.alignment = WD_ALIGN_PARAGRAPH.CENTER
    title_run = title_para.add_run("THREAT INTELLIGENCE REPORT")
    title_run.font.size      = Pt(22)
    title_run.font.bold      = True
    title_run.font.color.rgb = _CYAN

    doc.add_paragraph()

    sub_para = doc.add_paragraph()
    sub_para.alignment = WD_ALIGN_PARAGRAPH.CENTER
    sub_run = sub_para.add_run(report.title)
    sub_run.font.size      = Pt(14)
    sub_run.font.bold      = True
    sub_run.font.color.rgb = _BLACK

    doc.add_paragraph()

    meta_para = doc.add_paragraph()
    meta_para.alignment = WD_ALIGN_PARAGRAPH.CENTER
    sev_color = _SEV_COLORS.get(report.severity.value, _GRAY)
    _colored_run(meta_para, f"Severity: {report.severity.value.upper()}   ",
                 sev_color, bold=True, size=10)
    _colored_run(meta_para, f"Category: {report.category.value}   ", _CYAN, size=10)

    doc.add_paragraph()
    info_para = doc.add_paragraph()
    info_para.alignment = WD_ALIGN_PARAGRAPH.CENTER
    ts = report.timestamp.strftime("%Y-%m-%d %H:%M UTC")
    _colored_run(info_para, f"Generated: {ts}   |   Source: {report.source}   |   ID: {report.id}",
                 _GRAY, size=9)

    doc.add_page_break()

    # ── Executive Summary (Heading 1) ─────────────────────────────────────────
    _heading(doc, "Executive Summary", level=1)
    if report.summary:
        doc.add_paragraph(report.summary)
    else:
        doc.add_paragraph("No executive summary available.")

    # Key metrics table
    doc.add_paragraph()
    metrics = [
        ("IOCs Extracted",      str(len(report.iocs))),
        ("ATT&CK Techniques",   str(len(report.attck_techniques))),
        ("CVEs Referenced",     str(len(report.cve_ids))),
        ("Threat Actors",       str(len(report.threat_actors))),
        ("Severity",            report.severity.value.upper()),
        ("Category",            report.category.value),
    ]
    mtbl = doc.add_table(rows=len(metrics), cols=2)
    mtbl.style = "Table Grid"
    for i, (key, val) in enumerate(metrics):
        row = mtbl.rows[i]
        row.cells[0].text = key
        row.cells[1].text = val
        for run in row.cells[0].paragraphs[0].runs:
            run.font.bold      = True
            run.font.size      = Pt(8)
            run.font.color.rgb = _CYAN
        for run in row.cells[1].paragraphs[0].runs:
            run.font.size = Pt(8)

    # ── Threat Actors (Heading 2) ─────────────────────────────────────────────
    if report.threat_actors:
        _heading(doc, "Threat Actors", level=2)
        for actor in report.threat_actors:
            p    = doc.add_paragraph(style="List Bullet")
            run  = p.add_run(actor.name)
            run.font.bold = True
            if actor.aliases:
                p.add_run(f"  (aka {', '.join(actor.aliases)})")
            if actor.country:
                p.add_run(f"  [{actor.country}]")
            if actor.motivation:
                doc.add_paragraph(f"Motivation: {actor.motivation}",
                                  style="List Bullet 2")

    if report.cve_ids:
        _heading(doc, "CVE References", level=2)
        doc.add_paragraph("  ".join(report.cve_ids))

    # ── IOC Table (Heading 1) ─────────────────────────────────────────────────
    if report.iocs:
        doc.add_page_break()
        _heading(doc, f"Indicators of Compromise ({len(report.iocs)})", level=1)
        _ioc_table(doc, report)

    # ── MITRE ATT&CK (Heading 1) ──────────────────────────────────────────────
    if report.attck_techniques:
        doc.add_page_break()
        _heading(doc, f"MITRE ATT&CK Mapping ({len(report.attck_techniques)} techniques)", level=1)

        # Embed ATT&CK heatmap
        if include_charts:
            try:
                from threatlens.output.charts import generate_attck_heatmap
                heatmap_bytes = generate_attck_heatmap(report, white_bg=True)
                doc.add_picture(io.BytesIO(heatmap_bytes), width=Inches(6.0))
                last_para = doc.paragraphs[-1]
                last_para.alignment = WD_ALIGN_PARAGRAPH.CENTER
                doc.add_paragraph()
            except Exception:
                pass

        # Technique list grouped by tactic
        from threatlens.core.attck_mapper import get_tactic_summary
        for tactic, techs in get_tactic_summary(report.attck_techniques).items():
            _heading(doc, tactic, level=2)
            for t in techs:
                doc.add_paragraph(t, style="List Bullet 2")

    # ── Detection Rules (Heading 1) ───────────────────────────────────────────
    has_rules = report.yara_rule or report.sigma_rules or report.detection_rules
    if has_rules:
        doc.add_page_break()
        _heading(doc, "Detection Rules", level=1)

        if report.yara_rule:
            _heading(doc, "YARA Rule", level=2)
            _code_block(doc, report.yara_rule)
            doc.add_paragraph()

        if report.sigma_rules:
            _heading(doc, f"Sigma Rules ({len(report.sigma_rules)})", level=2)
            for i, rule in enumerate(report.sigma_rules, 1):
                sub = doc.add_paragraph()
                r   = sub.add_run(f"Rule {i}")
                r.font.bold      = True
                r.font.size      = Pt(8)
                r.font.color.rgb = _GRAY
                _code_block(doc, rule)
                doc.add_paragraph()

        if report.detection_rules:
            _heading(doc, "Additional Detection Notes", level=2)
            for note in report.detection_rules:
                doc.add_paragraph(note, style="List Bullet")

    # ── Charts (Heading 1) ────────────────────────────────────────────────────
    if include_charts:
        doc.add_page_break()
        _heading(doc, "Visual Analysis", level=1)

        try:
            from threatlens.output.charts import generate_ioc_bar_chart
            if report.iocs:
                _heading(doc, "IOC Type Distribution", level=2)
                bar_bytes = generate_ioc_bar_chart(report, white_bg=True)
                doc.add_picture(io.BytesIO(bar_bytes), width=Inches(5.5))
                doc.add_paragraph()
        except Exception:
            pass

    # ── Recommendations (Heading 1) ───────────────────────────────────────────
    if report.recommendations:
        doc.add_page_break()
        _heading(doc, "Recommendations", level=1)
        for i, rec in enumerate(report.recommendations, 1):
            p    = doc.add_paragraph(style="List Number")
            p.add_run(rec)

        if report.affected_products:
            _heading(doc, "Affected Products", level=2)
            for prod in report.affected_products:
                doc.add_paragraph(prod, style="List Bullet")

    # ── Serialize ─────────────────────────────────────────────────────────────
    buf = io.BytesIO()
    doc.save(buf)
    docx_bytes = buf.getvalue()

    if output_path is not None:
        Path(output_path).write_bytes(docx_bytes)

    return docx_bytes
