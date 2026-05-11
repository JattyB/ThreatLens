"""ThreatLens CLI — command-line interface for threat intelligence analysis.

Usage examples:
    # Analyze text from a file
    threatlens analyze -f report.txt

    # Analyze piped input
    cat advisory.txt | threatlens analyze

    # Analyze with inline text
    threatlens analyze -t "APT29 used spearphishing with CVE-2024-1234..."

    # Fetch and analyze from NVD
    threatlens feed nvd --days 3 --keyword "apache"

    # Launch the web dashboard
    threatlens dashboard

    # Extract IOCs only (no LLM)
    threatlens iocs -f report.txt
"""

from __future__ import annotations

import sys
from pathlib import Path

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

from threatlens import __version__

console = Console()


# ---------------------------------------------------------------------------
# CLI group
# ---------------------------------------------------------------------------

@click.group()
@click.version_option(__version__, prog_name="ThreatLens")
def cli():
    """ThreatLens — AI-powered threat intelligence analyzer.

    Analyze threat reports, extract IOCs, map to MITRE ATT&CK, and generate
    actionable intelligence using Claude AI.
    """
    pass


# ---------------------------------------------------------------------------
# analyze command
# ---------------------------------------------------------------------------

@cli.command()
@click.option("-f", "--file", "filepath", type=click.Path(exists=True), help="Path to text file")
@click.option("-t", "--text", "inline_text", type=str, help="Inline text to analyze")
@click.option("-s", "--source", default="cli", help="Source label for the report")
@click.option("--no-llm", is_flag=True, help="Skip LLM analysis (deterministic only)")
@click.option("-o", "--output", "output_dir", default="output", help="Output directory for reports")
@click.option("--json-only", is_flag=True, help="Output JSON only")
def analyze(filepath, inline_text, source, no_llm, output_dir, json_only):
    """Analyze threat intelligence text.

    Provide input via --file, --text, or stdin (pipe).
    """
    from threatlens.core.analyzer import ThreatAnalyzer
    from threatlens.output.reporter import save_report, to_json, to_markdown

    # Resolve input text
    text = _resolve_input(filepath, inline_text)
    if not text:
        console.print("[red]Error:[/] No input text provided. Use -f, -t, or pipe input.")
        raise SystemExit(1)

    console.print(Panel(
        f"[bold cyan]ThreatLens Analysis[/]\n"
        f"Source: {source} | Input: {len(text)} chars | LLM: {'off' if no_llm else 'on'}",
        border_style="cyan",
    ))

    analyzer = ThreatAnalyzer()

    with console.status("[cyan]Running analysis pipeline...", spinner="dots"):
        if no_llm:
            report = analyzer.analyze_without_llm(text=text, source=source)
        else:
            try:
                report = analyzer.analyze(text=text, source=source)
            except ValueError as e:
                console.print(f"[yellow]Warning:[/] {e}")
                console.print("[dim]Falling back to deterministic analysis...[/]")
                report = analyzer.analyze_without_llm(text=text, source=source)

    if json_only:
        console.print(to_json(report))
        return

    # Display results
    _display_report(report)

    # Save reports
    saved = save_report(report, output_dir=output_dir)
    console.print()
    for path in saved:
        console.print(f"[dim]Saved:[/] {path}")


# ---------------------------------------------------------------------------
# iocs command
# ---------------------------------------------------------------------------

@cli.command()
@click.option("-f", "--file", "filepath", type=click.Path(exists=True), help="Path to text file")
@click.option("-t", "--text", "inline_text", type=str, help="Inline text to extract IOCs from")
def iocs(filepath, inline_text):
    """Extract IOCs from text (no LLM required)."""
    from threatlens.core.ioc_extractor import extract_iocs

    text = _resolve_input(filepath, inline_text)
    if not text:
        console.print("[red]Error:[/] No input text provided.")
        raise SystemExit(1)

    results = extract_iocs(text)

    if not results:
        console.print("[yellow]No IOCs found in the input text.[/]")
        return

    table = Table(title=f"Extracted IOCs ({len(results)})", border_style="cyan")
    table.add_column("Type", style="cyan", width=12)
    table.add_column("Value", style="white")
    table.add_column("Confidence", justify="right", width=10)

    for ioc in results:
        table.add_row(
            ioc.ioc_type.value,
            ioc.value[:80],
            f"{ioc.confidence:.0%}",
        )

    console.print(table)


# ---------------------------------------------------------------------------
# feed command
# ---------------------------------------------------------------------------

@cli.command()
@click.argument("feed_name", type=click.Choice(["nvd", "urlhaus", "threatfox"]))
@click.option("--days", default=7, help="Look back N days (for NVD)")
@click.option("--keyword", default="", help="Keyword filter (for NVD)")
@click.option("--limit", default=15, help="Max entries to fetch")
@click.option("--analyze/--no-analyze", "do_analyze", default=True, help="Run LLM analysis on feed data")
@click.option("-o", "--output", "output_dir", default="output", help="Output directory")
def feed(feed_name, days, keyword, limit, do_analyze, output_dir):
    """Fetch and analyze data from a threat intelligence feed."""
    from threatlens.core.analyzer import ThreatAnalyzer
    from threatlens.feeds import FEED_REGISTRY
    from threatlens.output.reporter import save_report

    feed_cls = FEED_REGISTRY[feed_name]
    feed_instance = feed_cls()

    console.print(f"[cyan]Fetching from {feed_name}...[/]")

    with console.status(f"[cyan]Fetching {feed_name} feed...", spinner="dots"):
        result = feed_instance.fetch(days=days, limit=limit, keyword=keyword)

    if not result.raw_text or "Error" in result.raw_text:
        console.print(f"[red]Feed error:[/] {result.raw_text}")
        raise SystemExit(1)

    console.print(f"[green]Fetched {len(result.raw_text)} chars from {feed_name}[/]")

    if result.entries:
        table = Table(title=f"{feed_name.upper()} Entries", border_style="cyan")
        table.add_column("CVE", style="cyan", width=18)
        table.add_column("Severity", width=10)
        table.add_column("Score", justify="right", width=6)
        table.add_column("Description", max_width=60)

        for entry in result.entries[:limit]:
            sev_style = {
                "critical": "red bold",
                "high": "rgb(249,115,22)",
                "medium": "yellow",
                "low": "blue",
                "info": "dim",
            }.get(entry.severity.value, "dim")

            table.add_row(
                entry.cve_id,
                Text(entry.severity.value.upper(), style=sev_style),
                str(entry.cvss_score or "—"),
                entry.description[:80] + "..." if len(entry.description) > 80 else entry.description,
            )

        console.print(table)

    if do_analyze:
        analyzer = ThreatAnalyzer()
        console.print()

        with console.status("[cyan]Running LLM analysis on feed data...", spinner="dots"):
            try:
                report = analyzer.analyze(text=result.raw_text, source=f"feed:{feed_name}")
            except ValueError:
                console.print("[yellow]Warning: No API key. Using deterministic analysis.[/]")
                report = analyzer.analyze_without_llm(text=result.raw_text, source=f"feed:{feed_name}")

        _display_report(report)
        saved = save_report(report, output_dir=output_dir)
        for path in saved:
            console.print(f"[dim]Saved:[/] {path}")


# ---------------------------------------------------------------------------
# dashboard command
# ---------------------------------------------------------------------------

@cli.command()
@click.option("--host", default="127.0.0.1", help="Host to bind to")
@click.option("--port", default=8000, help="Port to listen on")
@click.option("--reload", is_flag=True, help="Enable auto-reload for development")
def dashboard(host, port, reload):
    """Launch the ThreatLens web dashboard."""
    import uvicorn

    console.print(Panel(
        f"[bold cyan]ThreatLens Dashboard[/]\n"
        f"Starting at [underline]http://{host}:{port}[/underline]\n"
        f"Press Ctrl+C to stop.",
        border_style="cyan",
    ))

    uvicorn.run(
        "threatlens.dashboard.app:app",
        host=host,
        port=port,
        reload=reload,
        log_level="info",
    )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _resolve_input(filepath: str | None, inline_text: str | None) -> str:
    """Resolve input text from file, inline arg, or stdin."""
    if filepath:
        return Path(filepath).read_text(encoding="utf-8")
    if inline_text:
        return inline_text
    if not sys.stdin.isatty():
        return sys.stdin.read()
    return ""


def _display_report(report) -> None:
    """Display a ThreatReport in the terminal using Rich."""
    from threatlens.core.attck_mapper import get_tactic_summary

    severity_colors = {
        "critical": "red bold",
        "high": "rgb(249,115,22) bold",
        "medium": "yellow",
        "low": "blue",
        "info": "dim",
    }

    sev_style = severity_colors.get(report.severity.value, "dim")

    # Header
    console.print()
    console.print(Panel(
        f"[bold]{report.title}[/]\n\n"
        f"Severity: [{sev_style}]{report.severity.value.upper()}[/]  |  "
        f"Category: [magenta]{report.category.value}[/]  |  "
        f"ID: [dim]{report.id}[/]",
        border_style="cyan",
        title="[bold cyan]◈ ANALYSIS COMPLETE[/]",
    ))

    # Summary
    if report.summary:
        console.print()
        console.print(f"[bold]Executive Summary[/]")
        console.print(f"[dim]{report.summary}[/]")

    # Threat Actors
    if report.threat_actors:
        console.print()
        console.print("[bold]Threat Actors[/]")
        for actor in report.threat_actors:
            aliases = f" (aka {', '.join(actor.aliases)})" if actor.aliases else ""
            console.print(f"  [cyan]▸[/] {actor.name}{aliases}")

    # IOCs
    if report.iocs:
        console.print()
        table = Table(title=f"IOCs ({len(report.iocs)})", border_style="cyan", show_lines=False)
        table.add_column("Type", style="cyan", width=12)
        table.add_column("Value", style="white")
        table.add_column("Conf", justify="right", width=6)

        for ioc in report.iocs[:25]:
            table.add_row(
                ioc.ioc_type.value,
                ioc.value[:70],
                f"{ioc.confidence:.0%}",
            )

        if len(report.iocs) > 25:
            table.add_row("...", f"+{len(report.iocs) - 25} more", "")

        console.print(table)

    # ATT&CK Techniques
    if report.attck_techniques:
        console.print()
        tactic_summary = get_tactic_summary(report.attck_techniques)
        tree = Tree("[bold]MITRE ATT&CK Mapping[/]", guide_style="cyan")

        for tactic, techs in tactic_summary.items():
            branch = tree.add(f"[bold cyan]{tactic}[/]")
            for t in techs:
                branch.add(f"[dim]{t}[/]")

        console.print(tree)

    # Recommendations
    if report.recommendations:
        console.print()
        console.print("[bold]Recommendations[/]")
        for i, rec in enumerate(report.recommendations, 1):
            console.print(f"  [cyan]{i}.[/] {rec}")

    console.print()
