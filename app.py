"""FastAPI-based threat intelligence dashboard.

Provides a web interface for:
  - Submitting text for analysis
  - Viewing analysis history
  - Browsing IOC and ATT&CK statistics
  - Fetching from live threat feeds

The dashboard uses server-side rendering with Jinja2 templates + htmx
for interactivity. This keeps the frontend simple (no Node/React build
step) while still feeling responsive.

Design decision: htmx over React/Vue
  - Zero build tooling (no webpack, no npm, no node_modules)
  - Server-rendered HTML is faster for data-heavy dashboards
  - htmx adds interactivity with minimal JavaScript
  - Easier to understand and maintain for a security engineer
  - Perfect for a portfolio project — demonstrates pragmatic tech choices
"""

from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from threatlens.core.analyzer import ThreatAnalyzer
from threatlens.feeds import FEED_REGISTRY
from threatlens.models import AnalysisRequest, Severity, ThreatCategory, ThreatReport
from threatlens.output.reporter import to_markdown

# ---------------------------------------------------------------------------
# App setup
# ---------------------------------------------------------------------------

DASHBOARD_DIR = Path(__file__).parent
TEMPLATES_DIR = DASHBOARD_DIR / "templates"
STATIC_DIR = DASHBOARD_DIR / "static"

app = FastAPI(
    title="ThreatLens Dashboard",
    description="AI-powered threat intelligence analyzer",
    version="1.0.0",
)

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

# In-memory report store (for demo purposes — production would use a DB)
report_store: list[ThreatReport] = []

# Lazy-initialized analyzer
_analyzer: ThreatAnalyzer | None = None


def get_analyzer() -> ThreatAnalyzer:
    """Get or create the ThreatAnalyzer singleton."""
    global _analyzer
    if _analyzer is None:
        _analyzer = ThreatAnalyzer()
    return _analyzer


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    """Main dashboard page."""
    stats = _compute_stats()
    return templates.TemplateResponse("index.html", {
        "request": request,
        "stats": stats,
        "reports": report_store[-10:][::-1],  # Last 10, newest first
        "feeds": list(FEED_REGISTRY.keys()),
    })


@app.post("/analyze", response_class=HTMLResponse)
async def analyze(request: Request):
    """Analyze submitted threat intelligence text.

    Returns an HTML fragment (for htmx) with the analysis results.
    """
    form = await request.form()
    text = str(form.get("text", ""))
    source = str(form.get("source", "dashboard"))
    use_llm = form.get("use_llm", "on") == "on"

    if len(text.strip()) < 10:
        return HTMLResponse(
            '<div class="error-msg">Please provide at least 10 characters of text.</div>'
        )

    analyzer = get_analyzer()

    try:
        if use_llm:
            report = analyzer.analyze(text=text, source=source)
        else:
            report = analyzer.analyze_without_llm(text=text, source=source)
    except Exception as e:
        return HTMLResponse(
            f'<div class="error-msg">Analysis failed: {e}</div>'
        )

    report_store.append(report)

    return templates.TemplateResponse("partials/report_card.html", {
        "request": request,
        "report": report,
        "markdown": to_markdown(report),
    })


@app.post("/feed/{feed_name}", response_class=HTMLResponse)
async def fetch_feed(request: Request, feed_name: str):
    """Fetch data from a threat feed and analyze it.

    Returns an HTML fragment with feed results.
    """
    feed_cls = FEED_REGISTRY.get(feed_name)
    if feed_cls is None:
        return HTMLResponse(f'<div class="error-msg">Unknown feed: {feed_name}</div>')

    try:
        feed = feed_cls()
        result = feed.fetch()
    except Exception as e:
        return HTMLResponse(f'<div class="error-msg">Feed error: {e}</div>')

    if not result.raw_text or "Error" in result.raw_text:
        return HTMLResponse(
            f'<div class="error-msg">Feed returned no data: {result.raw_text}</div>'
        )

    # Analyze the feed data
    analyzer = get_analyzer()
    try:
        report = analyzer.analyze(text=result.raw_text, source=f"feed:{feed_name}")
    except Exception:
        report = analyzer.analyze_without_llm(text=result.raw_text, source=f"feed:{feed_name}")

    report_store.append(report)

    return templates.TemplateResponse("partials/report_card.html", {
        "request": request,
        "report": report,
        "markdown": to_markdown(report),
    })


@app.get("/reports/{report_id}", response_class=HTMLResponse)
async def get_report(request: Request, report_id: str):
    """View a single report in detail."""
    report = next((r for r in report_store if r.id == report_id), None)
    if report is None:
        return HTMLResponse('<div class="error-msg">Report not found.</div>')

    return templates.TemplateResponse("report_detail.html", {
        "request": request,
        "report": report,
        "markdown": to_markdown(report),
    })


@app.get("/api/stats")
async def api_stats():
    """JSON API endpoint for dashboard statistics."""
    return _compute_stats()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _compute_stats() -> dict:
    """Compute aggregate statistics from all stored reports."""
    if not report_store:
        return {
            "total_reports": 0,
            "total_iocs": 0,
            "severity_breakdown": {},
            "category_breakdown": {},
            "top_techniques": [],
        }

    severity_counts: dict[str, int] = {}
    category_counts: dict[str, int] = {}
    technique_counts: dict[str, int] = {}
    total_iocs = 0

    for report in report_store:
        sev = report.severity.value
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

        cat = report.category.value
        category_counts[cat] = category_counts.get(cat, 0) + 1

        total_iocs += len(report.iocs)

        for tech in report.attck_techniques:
            key = f"{tech.technique_id} — {tech.name}"
            technique_counts[key] = technique_counts.get(key, 0) + 1

    # Top 10 techniques
    sorted_techs = sorted(technique_counts.items(), key=lambda x: x[1], reverse=True)
    top_techniques = [
        {"name": name, "count": count}
        for name, count in sorted_techs[:10]
    ]

    return {
        "total_reports": len(report_store),
        "total_iocs": total_iocs,
        "severity_breakdown": severity_counts,
        "category_breakdown": category_counts,
        "top_techniques": top_techniques,
    }
