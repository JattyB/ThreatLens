"""ThreatLens CLI -- command-line interface for threat intelligence analysis."""

from __future__ import annotations

import sys
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

from threatlens import __version__

console = Console()


@click.group()
@click.version_option(__version__, prog_name="ThreatLens")
@click.option("--db", "db_path", envvar="THREATLENS_DB_PATH", default=None,
              help="Override DB path (or set THREATLENS_DB_PATH env var)")
@click.pass_context
def cli(ctx, db_path):
    """ThreatLens -- AI-powered threat intelligence analyzer.

    Analyze threat reports, extract IOCs, map to MITRE ATT&CK, and generate
    actionable intelligence using Claude AI.
    """
    ctx.ensure_object(dict)
    ctx.obj["db_path"] = db_path


def _open_db(ctx_obj: dict):
    from threatlens.db import ThreatLensDB
    return ThreatLensDB(db_path=ctx_obj.get("db_path"))


@cli.command()
@click.option("-f", "--file", "filepath", type=click.Path(exists=True), help="Path to text file")
@click.option("-t", "--text", "inline_text", type=str, help="Inline text to analyze")
@click.option("-s", "--source", default="cli", help="Source label for the report")
@click.option("--no-llm", is_flag=True, help="Skip LLM analysis (deterministic only)")
@click.option("-o", "--output", "output_dir", default="output", help="Output directory for reports")
@click.option("--json-only", is_flag=True, help="Output JSON only (shorthand for --format json)")
@click.option("--format", "fmt",
              type=click.Choice(["md", "json", "pdf", "docx", "all"], case_sensitive=False),
              multiple=True,
              help="Output format(s). Use multiple times or 'all'. Default: md + json.")
@click.option("--rules", "show_rules", is_flag=True, help="Display YARA and Sigma rules after analysis")
@click.pass_context
def analyze(ctx, filepath, inline_text, source, no_llm, output_dir, json_only, fmt, show_rules):
    """Analyze threat intelligence text OR ask a threat intelligence question.

    Provide input via --file, --text, or stdin (pipe).

    \b
    Examples:
      threatlens analyze -t "What actors target the financial sector?"
      threatlens analyze -t "Recent ransomware campaigns 2025"
      threatlens analyze -t "LockBit tactics and known IOCs"
      threatlens analyze -f advisory.txt
    """
    from threatlens.core.analyzer import ThreatAnalyzer
    from threatlens.db import ThreatCorrelator
    from threatlens.output.reporter import save_report, to_json, to_markdown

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

    # Persist to DB and run correlation
    db = _open_db(ctx.obj)
    correlator = ThreatCorrelator(db)
    correlation = correlator.correlate_report(report)
    report.correlation_results = correlation
    db.save_report(report)

    if json_only:
        from threatlens.output.reporter import to_json
        console.print(to_json(report))
        return

    _display_report(report)

    if correlation.total_correlated > 0:
        console.print()
        console.print(Panel(
            f"[bold yellow][!] {correlation.total_correlated} IOC(s) correlated with previous reports![/]\n"
            f"Run [cyan]threatlens correlate {report.id}[/] for details.",
            border_style="yellow",
            title="[bold yellow]>> CORRELATION ALERT[/]",
        ))

    if show_rules:
        _display_rules(report)

    # Resolve output formats
    formats: list[str]
    if fmt:
        if "all" in fmt:
            formats = ["md", "json", "pdf", "docx"]
        else:
            formats = list(fmt)
    else:
        formats = ["md", "json"]

    saved = save_report(report, output_dir=output_dir, formats=formats)
    console.print()
    for path in saved:
        console.print(f"[dim]Saved:[/] {path}")
    console.print(f"[dim]DB:[/] {db.db_path}")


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


@cli.command()
@click.argument("feed_name", type=click.Choice([
    "nvd", "cisa_kev", "github_advisory",
    "hackernews", "bleepingcomputer",
    "otx", "pulsedive",
]))
@click.option("--days", default=7, help="Look back N days")
@click.option("--keyword", default="", help="Keyword filter (for NVD)")
@click.option("--limit", default=15, help="Max entries to fetch")
@click.option("--analyze/--no-analyze", "do_analyze", default=True, help="Run LLM analysis on feed data")
@click.option("-o", "--output", "output_dir", default="output", help="Output directory")
@click.pass_context
def feed(ctx, feed_name, days, keyword, limit, do_analyze, output_dir):
    """Fetch and analyze data from a threat intelligence feed."""
    from threatlens.core.analyzer import ThreatAnalyzer
    from threatlens.db import ThreatCorrelator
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
                str(entry.cvss_score or "--"),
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

        db = _open_db(ctx.obj)
        correlator = ThreatCorrelator(db)
        report.correlation_results = correlator.correlate_report(report)
        db.save_report(report)

        _display_report(report)
        saved = save_report(report, output_dir=output_dir)
        for path in saved:
            console.print(f"[dim]Saved:[/] {path}")


@cli.command("generate-rules")
@click.option("-f", "--file", "filepath", type=click.Path(exists=True), help="Path to text file")
@click.option("-t", "--text", "inline_text", type=str, help="Inline text to analyze")
@click.option("-s", "--source", default="cli", help="Source label for the report")
@click.option("--no-llm", is_flag=True, default=True, help="Use deterministic analysis (default)")
@click.option("-o", "--output", "output_dir", default="output", help="Output directory for rules")
@click.option("--yara/--no-yara", "emit_yara", default=True, help="Generate YARA rules")
@click.option("--sigma/--no-sigma", "emit_sigma", default=True, help="Generate Sigma rules")
def generate_rules_cmd(filepath, inline_text, source, no_llm, output_dir, emit_yara, emit_sigma):
    """Generate YARA and Sigma detection rules from threat text."""
    from threatlens.core.analyzer import ThreatAnalyzer
    from threatlens.rules import generate_yara, generate_sigma

    text = _resolve_input(filepath, inline_text)
    if not text:
        console.print("[red]Error:[/] No input text provided. Use -f, -t, or pipe input.")
        raise SystemExit(1)

    analyzer = ThreatAnalyzer()
    with console.status("[cyan]Running analysis pipeline...", spinner="dots"):
        report = analyzer.analyze_without_llm(text=text, source=source)

    console.print(f"[cyan]Mapped {len(report.attck_techniques)} ATT&CK techniques, "
                  f"{len(report.iocs)} IOCs[/]")

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    if emit_yara:
        yara_text = generate_yara(report)
        yara_path = out / f"{report.id}.yar"
        yara_path.write_text(yara_text, encoding="utf-8")
        rule_count = yara_text.count("\nrule ")
        console.print(f"[green]YARA ({rule_count} rules):[/] {yara_path}")

    if emit_sigma:
        sigma_text = generate_sigma(report)
        sigma_path = out / f"{report.id}_sigma.yaml"
        sigma_path.write_text(sigma_text, encoding="utf-8")
        rule_count = sigma_text.count("\ntitle:")
        console.print(f"[green]Sigma ({rule_count} rules):[/] {sigma_path}")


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


# -- Persistence commands ------------------------------------------------------

@cli.command()
@click.option("--limit", default=20, show_default=True, help="Number of reports to show")
@click.option("--severity", default=None, help="Filter by severity (critical/high/medium/low/info)")
@click.option("--category", default=None, help="Filter by category")
@click.pass_context
def history(ctx, limit, severity, category):
    """List past analysis reports."""
    db = _open_db(ctx.obj)
    reports = db.list_reports(limit=limit, severity=severity, category=category)

    if not reports:
        console.print("[yellow]No reports found. Run 'threatlens analyze' first.[/]")
        return

    sev_colors = {
        "critical": "red bold", "high": "rgb(249,115,22)", "medium": "yellow",
        "low": "blue", "info": "dim",
    }

    table = Table(title=f"Report History ({len(reports)})", border_style="cyan")
    table.add_column("ID", style="dim", width=10)
    table.add_column("Timestamp", width=20)
    table.add_column("Sev", width=8)
    table.add_column("Category", width=14)
    table.add_column("Title", max_width=40)
    table.add_column("IOCs", justify="right", width=5)

    for r in reports:
        sev_style = sev_colors.get(r.severity.value, "dim")
        table.add_row(
            r.id,
            r.timestamp.strftime("%Y-%m-%d %H:%M"),
            Text(r.severity.value.upper(), style=sev_style),
            r.category.value,
            r.title[:40],
            str(len(r.iocs)),
        )

    console.print(table)


@cli.command("report")
@click.argument("report_id")
@click.option("--pdf",  "export_pdf",  is_flag=True, help="Also save as PDF")
@click.option("--docx", "export_docx", is_flag=True, help="Also save as DOCX")
@click.option("-o", "--output-dir", "output_dir", default="output", show_default=True,
              help="Directory for exported files")
@click.pass_context
def show_report(ctx, report_id, export_pdf, export_docx, output_dir):
    """Display a full past report by ID."""
    from threatlens.output.reporter import save_report

    db = _open_db(ctx.obj)
    report = db.get_report(report_id)
    if report is None:
        console.print(f"[red]No report found with ID:[/] {report_id}")
        raise SystemExit(1)
    _display_report(report)

    extra_fmts = []
    if export_pdf:
        extra_fmts.append("pdf")
    if export_docx:
        extra_fmts.append("docx")
    if extra_fmts:
        saved = save_report(report, output_dir=output_dir, formats=extra_fmts)
        console.print()
        for path in saved:
            console.print(f"[dim]Saved:[/] {path}")


@cli.command()
@click.argument("query")
@click.pass_context
def search(ctx, query):
    """Search IOCs across all reports."""
    db = _open_db(ctx.obj)
    matches = db.find_iocs(query)

    if not matches:
        console.print(f"[yellow]No IOCs matching '{query}' found.[/]")
        return

    table = Table(title=f"IOC Search: '{query}' ({len(matches)} matches)", border_style="cyan")
    table.add_column("Value", style="white")
    table.add_column("Type", style="cyan", width=12)
    table.add_column("Report ID", style="dim", width=10)
    table.add_column("Title", max_width=35)
    table.add_column("Severity", width=8)
    table.add_column("Timestamp", width=20)

    sev_colors = {
        "critical": "red bold", "high": "rgb(249,115,22)", "medium": "yellow",
        "low": "blue", "info": "dim",
    }

    for m in matches:
        sev_style = sev_colors.get(m["severity"], "dim")
        table.add_row(
            m["value"][:50],
            m["ioc_type"],
            m["report_id"],
            m["report_title"][:35],
            Text(m["severity"].upper(), style=sev_style),
            m["timestamp"][:16],
        )

    console.print(table)


@cli.command()
@click.argument("report_id")
@click.pass_context
def correlate(ctx, report_id):
    """Show correlations for a report -- related reports sharing IOCs."""
    from threatlens.db import ThreatCorrelator

    db = _open_db(ctx.obj)
    report = db.get_report(report_id)
    if report is None:
        console.print(f"[red]No report found with ID:[/] {report_id}")
        raise SystemExit(1)

    correlator = ThreatCorrelator(db)
    related = correlator.get_related_reports(report_id)

    console.print(Panel(
        f"[bold]{report.title}[/]\n"
        f"ID: [dim]{report.id}[/]  |  "
        f"IOCs: [cyan]{len(report.iocs)}[/]  |  "
        f"Timestamp: [dim]{report.timestamp.strftime('%Y-%m-%d %H:%M')}[/]",
        border_style="cyan",
        title="[bold cyan]>> CORRELATION REPORT[/]",
    ))

    if not related:
        console.print("[yellow]No correlations found -- no other reports share IOCs with this one.[/]")
        return

    console.print(f"\n[bold]Related Reports ({len(related)})[/]")
    table = Table(border_style="cyan", show_lines=False)
    table.add_column("Report ID", style="dim", width=10)
    table.add_column("Title", max_width=40)
    table.add_column("Source", width=12)
    table.add_column("Severity", width=8)
    table.add_column("Shared IOCs", justify="right", width=11)
    table.add_column("Timestamp", width=18)

    sev_colors = {
        "critical": "red bold", "high": "rgb(249,115,22)", "medium": "yellow",
        "low": "blue", "info": "dim",
    }

    for r in related:
        sev_style = sev_colors.get(r["severity"], "dim")
        table.add_row(
            r["report_id"],
            r["title"][:40],
            r["source"][:12],
            Text(r["severity"].upper(), style=sev_style),
            str(r["shared_iocs"]),
            r["timestamp"][:16],
        )
    console.print(table)

    # Show shared IOC details for top match
    if related:
        top = related[0]
        shared = top["shared_values"][:15]
        console.print(f"\n[bold]Shared IOCs with [cyan]{top['report_id']}[/]:[/]")
        for v in shared:
            console.print(f"  [cyan]-[/] {v}")
        if len(top["shared_values"]) > 15:
            console.print(f"  [dim]... and {len(top['shared_values']) - 15} more[/]")


@cli.command()
@click.pass_context
def stats(ctx):
    """Show aggregate statistics across all reports."""
    db = _open_db(ctx.obj)
    s = db.get_stats()

    console.print(Panel(
        f"[bold cyan]ThreatLens Statistics[/]\n"
        f"DB: [dim]{db.db_path}[/]",
        border_style="cyan",
    ))

    console.print(f"\n[bold]Totals[/]")
    console.print(f"  Reports: [cyan]{s['total_reports']}[/]")
    console.print(f"  IOCs:    [cyan]{s['total_iocs']}[/]")

    if s["severity_breakdown"]:
        console.print(f"\n[bold]By Severity[/]")
        sev_colors = {
            "critical": "red bold", "high": "rgb(249,115,22)", "medium": "yellow",
            "low": "blue", "info": "dim",
        }
        for sev, count in sorted(s["severity_breakdown"].items()):
            style = sev_colors.get(sev, "dim")
            console.print(f"  [{style}]{sev.upper():10}[/] {count}")

    if s["category_breakdown"]:
        console.print(f"\n[bold]By Category[/]")
        for cat, count in sorted(s["category_breakdown"].items(), key=lambda x: -x[1]):
            console.print(f"  [magenta]{cat:18}[/] {count}")

    if s["top_techniques"]:
        console.print(f"\n[bold]Top Techniques[/]")
        for t in s["top_techniques"]:
            console.print(f"  [cyan]{t['name']:40}[/] {t['count']:>3}x")

    if s.get("top_iocs"):
        console.print(f"\n[bold]Top IOCs by Frequency[/]")
        for ioc in s["top_iocs"]:
            console.print(
                f"  [white]{ioc['value'][:45]:46}[/] "
                f"[dim]{ioc['ioc_type']:12}[/] {ioc['count']:>3}x"
            )


@cli.command("db")
@click.option("--reset", is_flag=True, help="Delete and reset the database")
@click.pass_context
def db_cmd(ctx, reset):
    """Manage the ThreatLens database."""
    from threatlens.db import ThreatLensDB

    db_path = ctx.obj.get("db_path") or ThreatLensDB()._default_db_path() if False else None
    # Resolve actual path
    db = _open_db(ctx.obj)
    console.print(f"[bold]DB path:[/] {db.db_path}")

    if reset:
        if not click.confirm(
            f"[red]Delete entire database at {db.db_path}?[/] This cannot be undone.",
            default=False,
        ):
            console.print("[dim]Aborted.[/]")
            return
        db.db_path.unlink(missing_ok=True)
        console.print("[green]Database deleted.[/]")
    else:
        s = db.get_stats()
        console.print(f"Reports: {s['total_reports']}  |  IOCs: {s['total_iocs']}")


@cli.command("rules")
@click.argument("report_id")
@click.pass_context
def show_rules_cmd(ctx, report_id):
    """Display YARA and Sigma rules for a saved report."""
    db = _open_db(ctx.obj)
    report = db.get_report(report_id)
    if report is None:
        console.print(f"[red]No report found with ID:[/] {report_id}")
        raise SystemExit(1)

    if not report.yara_rule or not report.sigma_rules:
        from threatlens.rules import generate_yara_rule, generate_sigma_rules
        report.yara_rule = generate_yara_rule(report)
        report.sigma_rules = generate_sigma_rules(report)

    _display_rules(report)


@cli.command("export")
@click.argument("report_id")
@click.option("-o", "--output-dir", "output_dir", default="./exports", show_default=True,
              help="Directory to write exported files")
@click.option("--format", "fmt",
              type=click.Choice(["md", "json", "pdf", "docx", "all"], case_sensitive=False),
              multiple=True,
              default=["pdf", "docx"],
              show_default=True,
              help="Format(s) to export. Use 'all' for every format.")
@click.pass_context
def export_cmd(ctx, report_id, output_dir, fmt):
    """Export a saved report to PDF, DOCX, Markdown, or JSON."""
    from threatlens.output.reporter import save_report

    db = _open_db(ctx.obj)
    report = db.get_report(report_id)
    if report is None:
        console.print(f"[red]No report found with ID:[/] {report_id}")
        raise SystemExit(1)

    formats: list[str]
    if "all" in fmt:
        formats = ["md", "json", "pdf", "docx"]
    else:
        formats = list(fmt) if fmt else ["pdf", "docx"]

    console.print(f"[cyan]Exporting report {report_id} as {', '.join(formats)}...[/]")
    with console.status("[cyan]Generating export files...", spinner="dots"):
        saved = save_report(report, output_dir=output_dir, formats=formats)

    for path in saved:
        console.print(f"[green]Saved:[/] {path}")


@cli.command("actors")
@click.option("--sort-by", "sort_by", default="report_count",
              type=click.Choice(["report_count", "last_seen", "name"]),
              show_default=True,
              help="Column to sort by")
@click.pass_context
def actors_cmd(ctx, sort_by):
    """List all tracked threat actors."""
    from threatlens.db.actor_tracker import ThreatActorTracker

    db = _open_db(ctx.obj)
    tracker = ThreatActorTracker(db)
    actors = tracker.list_actors(sort_by=sort_by)

    if not actors:
        console.print("[yellow]No threat actors tracked yet. Run 'threatlens analyze' to extract actors.[/]")
        return

    sev_colors = {
        "critical": "red bold", "high": "rgb(249,115,22)", "medium": "yellow",
        "low": "blue", "info": "dim",
    }

    table = Table(title=f"Threat Actors ({len(actors)})", border_style="cyan")
    table.add_column("Name", style="bold cyan", min_width=14)
    table.add_column("Aliases", max_width=28, style="dim")
    table.add_column("Country", width=14)
    table.add_column("Reports", justify="right", width=8)
    table.add_column("Last Seen", width=12)
    table.add_column("Top Technique", width=15)

    for actor in actors:
        alias_list = actor["aliases"][:2]
        aliases = " / ".join(alias_list)
        if len(actor["aliases"]) > 2:
            aliases += f" +{len(actor['aliases']) - 2}"
        last_seen = actor["last_seen"][:10] if actor["last_seen"] else "—"
        table.add_row(
            actor["name"],
            aliases or "—",
            actor["country"] or "—",
            str(actor["report_count"]),
            last_seen,
            actor["top_technique"] or "—",
        )

    console.print(table)


@cli.command("actor")
@click.argument("name")
@click.option("--iocs",       is_flag=True, help="Show associated IOCs")
@click.option("--techniques", is_flag=True, help="Show ATT&CK techniques")
@click.pass_context
def actor_cmd(ctx, name, iocs, techniques):
    """Show full profile for a threat actor by name."""
    from threatlens.db.actor_tracker import ThreatActorTracker

    db = _open_db(ctx.obj)
    tracker = ThreatActorTracker(db)
    profile = tracker.get_actor_profile(name)

    if profile is None:
        console.print(f"[red]No actor found matching:[/] {name}")
        raise SystemExit(1)

    info_lines = [f"[bold cyan]{profile['name']}[/]"]
    if profile["aliases"]:
        info_lines.append(f"[dim]aka: {', '.join(profile['aliases'])}[/]")
    if profile["country"]:
        info_lines.append(f"Country: [cyan]{profile['country']}[/]")
    if profile["motivation"]:
        info_lines.append(f"Motivation: {profile['motivation']}")
    first = profile["first_seen"][:10] if profile["first_seen"] else "—"
    last  = profile["last_seen"][:10]  if profile["last_seen"]  else "—"
    info_lines.append(
        f"\nFirst seen: [dim]{first}[/]  |  Last seen: [dim]{last}[/]"
        f"  |  Reports: [cyan]{profile['report_count']}[/]"
    )
    console.print(Panel("\n".join(info_lines), border_style="cyan",
                        title="[bold cyan]>> ACTOR PROFILE[/]"))

    if profile["seen_in"]:
        console.print("\n[bold]Reports[/]")
        sev_colors = {
            "critical": "red bold", "high": "rgb(249,115,22)", "medium": "yellow",
            "low": "blue", "info": "dim",
        }
        rpt_table = Table(border_style="cyan", show_lines=False)
        rpt_table.add_column("ID", style="dim", width=10)
        rpt_table.add_column("Severity", width=8)
        rpt_table.add_column("Source", width=16)
        rpt_table.add_column("Timestamp", width=18)
        for ref in profile["seen_in"]:
            sev_style = sev_colors.get(ref["severity"], "dim")
            rpt_table.add_row(
                ref["id"],
                Text(ref["severity"].upper(), style=sev_style),
                ref["source"][:16],
                ref["timestamp"][:16],
            )
        console.print(rpt_table)

    if techniques and profile["techniques"]:
        console.print("\n[bold]ATT&CK Techniques[/]")
        for t in profile["techniques"][:15]:
            console.print(f"  [cyan]{t['technique_id']:12}[/] {t['tactic']:22} {t['freq']}x")

    if iocs and profile["iocs"]:
        console.print("\n[bold]Associated IOCs[/]")
        ioc_table = Table(border_style="cyan", show_lines=False)
        ioc_table.add_column("Type", style="cyan", width=12)
        ioc_table.add_column("Value", style="white")
        for ioc in profile["iocs"][:30]:
            ioc_table.add_row(ioc["ioc_type"], ioc["value"][:70])
        console.print(ioc_table)


@cli.command("merge-actors")
@click.argument("primary")
@click.argument("alias")
@click.pass_context
def merge_actors_cmd(ctx, primary, alias):
    """Merge ALIAS actor profile into PRIMARY.

    The alias profile is deleted and its name becomes a known alias of PRIMARY.
    All linked reports are transferred to PRIMARY.
    """
    from threatlens.db.actor_tracker import ThreatActorTracker

    if not click.confirm(
        f"Merge '{alias}' into '{primary}'? The alias profile will be deleted.",
        default=False,
    ):
        console.print("[dim]Aborted.[/]")
        return

    db = _open_db(ctx.obj)
    tracker = ThreatActorTracker(db)
    success = tracker.merge_actors(primary, alias)

    if success:
        console.print(f"[green]Merged:[/] '{alias}' → '{primary}'")
    else:
        console.print(f"[red]Merge failed.[/] One or both actor names not found.")
        console.print(f"  Tip: Run [cyan]threatlens actors[/] to list all tracked actors.")
        raise SystemExit(1)


@cli.command("export-rules")
@click.argument("report_id")
@click.option("-o", "--output-dir", "output_dir", default="./rules", show_default=True,
              help="Directory to write .yar and .yml files")
@click.pass_context
def export_rules_cmd(ctx, report_id, output_dir):
    """Export YARA (.yar) and Sigma (.yml) rule files for a saved report."""
    from threatlens.rules import generate_yara_rule, generate_sigma_rules

    db = _open_db(ctx.obj)
    report = db.get_report(report_id)
    if report is None:
        console.print(f"[red]No report found with ID:[/] {report_id}")
        raise SystemExit(1)

    yara_text = report.yara_rule or generate_yara_rule(report)
    sigma_rules = report.sigma_rules or generate_sigma_rules(report)
    sigma_text = "\n---\n".join(sigma_rules)

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    yar_path = out / f"threatlens_{report_id}.yar"
    yml_path = out / f"threatlens_{report_id}.yml"

    yar_path.write_text(yara_text, encoding="utf-8")
    yml_path.write_text(sigma_text, encoding="utf-8")

    console.print(f"[green]YARA:[/] {yar_path}")
    console.print(f"[green]Sigma:[/] {yml_path}  ({len(sigma_rules)} rules)")


# -- helpers -------------------------------------------------------------------

def _display_rules(report) -> None:
    """Display YARA and Sigma rules with Rich syntax highlighting."""
    from rich.syntax import Syntax

    console.print()
    console.print(f"[bold cyan]== YARA Rule ==[/]  (report {report.id})")
    if report.yara_rule:
        syntax = Syntax(report.yara_rule, "c", theme="monokai", line_numbers=False, word_wrap=True)
        console.print(syntax)
    else:
        console.print("[yellow]No YARA rule generated.[/]")

    console.print()
    console.print(f"[bold cyan]== Sigma Rules ({len(report.sigma_rules)}) ==[/]")
    if report.sigma_rules:
        for i, rule in enumerate(report.sigma_rules, 1):
            console.print(f"\n[dim]-- Rule {i} --[/]")
            syntax = Syntax(rule, "yaml", theme="monokai", line_numbers=False, word_wrap=True)
            console.print(syntax)
    else:
        console.print("[yellow]No Sigma rules generated.[/]")


def _resolve_input(filepath: str | None, inline_text: str | None) -> str:
    if filepath:
        return Path(filepath).read_text(encoding="utf-8")
    if inline_text:
        return inline_text
    if not sys.stdin.isatty():
        return sys.stdin.read()
    return ""


def _display_report(report) -> None:
    from threatlens.core.attck_mapper import get_tactic_summary

    severity_colors = {
        "critical": "red bold",
        "high": "rgb(249,115,22) bold",
        "medium": "yellow",
        "low": "blue",
        "info": "dim",
    }
    sev_style = severity_colors.get(report.severity.value, "dim")

    console.print()
    console.print(Panel(
        f"[bold]{report.title}[/]\n\n"
        f"Severity: [{sev_style}]{report.severity.value.upper()}[/]  |  "
        f"Category: [magenta]{report.category.value}[/]  |  "
        f"ID: [dim]{report.id}[/]",
        border_style="cyan",
        title="[bold cyan]>> ANALYSIS COMPLETE[/]",
    ))

    if report.summary:
        console.print()
        console.print("[bold]Executive Summary[/]")
        console.print(f"[dim]{report.summary}[/]")

    if report.threat_actors:
        console.print()
        console.print("[bold]Threat Actors[/]")
        for actor in report.threat_actors:
            aliases = f" (aka {', '.join(actor.aliases)})" if actor.aliases else ""
            console.print(f"  [cyan]-[/] {actor.name}{aliases}")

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

    if report.attck_techniques:
        console.print()
        tactic_summary = get_tactic_summary(report.attck_techniques)
        tree = Tree("[bold]MITRE ATT&CK Mapping[/]", guide_style="cyan")
        for tactic, techs in tactic_summary.items():
            branch = tree.add(f"[bold cyan]{tactic}[/]")
            for t in techs:
                branch.add(f"[dim]{t}[/]")
        console.print(tree)

    if report.recommendations:
        console.print()
        console.print("[bold]Recommendations[/]")
        for i, rec in enumerate(report.recommendations, 1):
            console.print(f"  [cyan]{i}.[/] {rec}")

    console.print()
