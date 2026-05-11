"""Report generation — Markdown, JSON, and file output."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from threatlens.models import ThreatReport


def to_markdown(report: ThreatReport) -> str:
    """Render a ThreatReport as a Markdown string."""
    lines: list[str] = []

    lines.append(f"# {report.title}")
    lines.append(f"\n**ID:** `{report.id}`  ")
    lines.append(f"**Source:** {report.source}  ")
    lines.append(f"**Timestamp:** {report.timestamp.strftime('%Y-%m-%d %H:%M UTC')}  ")
    lines.append(f"**Severity:** {report.severity.value.upper()}  ")
    lines.append(f"**Category:** {report.category.value}")

    if report.summary:
        lines.append(f"\n## Executive Summary\n\n{report.summary}")

    if report.threat_actors:
        lines.append("\n## Threat Actors\n")
        for actor in report.threat_actors:
            aliases = f" (aka {', '.join(actor.aliases)})" if actor.aliases else ""
            country = f" — {actor.country}" if actor.country else ""
            motivation = f" | Motivation: {actor.motivation}" if actor.motivation else ""
            lines.append(f"- **{actor.name}**{aliases}{country}{motivation}")

    if report.cve_ids:
        lines.append(f"\n## CVEs\n\n{', '.join(report.cve_ids)}")

    if report.affected_products:
        lines.append("\n## Affected Products\n")
        for p in report.affected_products:
            lines.append(f"- {p}")

    if report.iocs:
        lines.append(f"\n## Indicators of Compromise ({len(report.iocs)})\n")
        lines.append("| Type | Value | Confidence |")
        lines.append("|------|-------|------------|")
        for ioc in report.iocs:
            lines.append(f"| {ioc.ioc_type.value} | `{ioc.value}` | {ioc.confidence:.0%} |")

    if report.attck_techniques:
        lines.append(f"\n## MITRE ATT&CK Techniques ({len(report.attck_techniques)})\n")
        lines.append("| ID | Name | Tactic |")
        lines.append("|----|------|--------|")
        for t in report.attck_techniques:
            lines.append(f"| {t.technique_id} | {t.name} | {t.tactic} |")

    if report.recommendations:
        lines.append("\n## Recommendations\n")
        for i, rec in enumerate(report.recommendations, 1):
            lines.append(f"{i}. {rec}")

    if report.detection_rules:
        lines.append("\n## Detection Rules\n")
        for rule in report.detection_rules:
            lines.append(f"```\n{rule}\n```")

    if report.yara_rule:
        lines.append("\n## YARA Detection Rules\n")
        lines.append(f"```\n{report.yara_rule}\n```")

    if report.sigma_rules:
        lines.append("\n## Sigma Detection Rules\n")
        for i, sigma in enumerate(report.sigma_rules, 1):
            lines.append(f"### Rule {i}\n")
            lines.append(f"```yaml\n{sigma}\n```\n")

    return "\n".join(lines)


def to_json(report: ThreatReport) -> str:
    """Serialize a ThreatReport to a JSON string."""
    return report.model_dump_json(indent=2)


def save_report(
    report: ThreatReport,
    output_dir: str = "output",
    formats: list[str] | None = None,
) -> list[Path]:
    """Save report in the requested formats.

    Args:
        report: The ThreatReport to save.
        output_dir: Directory to write files into.
        formats: List of format strings — any of "md", "json", "pdf", "docx".
                 Defaults to ["md", "json"] when None.

    Returns:
        List of Paths to every saved file.
    """
    if formats is None:
        formats = ["md", "json"]

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    timestamp = report.timestamp.strftime("%Y%m%d_%H%M%S")
    base_name = f"{timestamp}_{report.id}"
    saved: list[Path] = []

    if "md" in formats:
        md_path = out / f"{base_name}.md"
        md_path.write_text(to_markdown(report), encoding="utf-8")
        saved.append(md_path)

    if "json" in formats:
        json_path = out / f"{base_name}.json"
        json_path.write_text(to_json(report), encoding="utf-8")
        saved.append(json_path)

    if "pdf" in formats:
        try:
            from threatlens.output.pdf_exporter import generate_pdf
            pdf_path = out / f"{base_name}.pdf"
            generate_pdf(report, output_path=pdf_path)
            saved.append(pdf_path)
        except Exception as e:
            import sys
            print(f"[yellow]PDF generation skipped: {e}[/]", file=sys.stderr)

    if "docx" in formats:
        try:
            from threatlens.output.docx_exporter import generate_docx
            docx_path = out / f"{base_name}.docx"
            generate_docx(report, output_path=docx_path)
            saved.append(docx_path)
        except Exception as e:
            import sys
            print(f"[yellow]DOCX generation skipped: {e}[/]", file=sys.stderr)

    return saved
