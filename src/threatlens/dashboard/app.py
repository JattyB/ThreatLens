"""FastAPI-based threat intelligence dashboard."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from threatlens.core.analyzer import ThreatAnalyzer
from threatlens.db.database import ReportDB
from threatlens.feeds import FEED_REGISTRY
from threatlens.models import AnalysisRequest, Severity, ThreatCategory, ThreatReport
from threatlens.output.pdf_exporter import generate_pdf
from threatlens.output.reporter import to_markdown

DASHBOARD_DIR = Path(__file__).parent
TEMPLATES_DIR = DASHBOARD_DIR / "templates"
STATIC_DIR    = DASHBOARD_DIR / "static"

app = FastAPI(
    title="ThreatLens Dashboard",
    description="AI-powered threat intelligence analyzer",
    version="2.0.0",
)

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

db = ReportDB()

_analyzer: ThreatAnalyzer | None = None

_ERROR_INDICATORS = (
    "error fetching",
    " error: client error",
    " api error:",
    "401",
    "403",
    "unauthorized",
    "forbidden",
    "timed out",
    "connection refused",
    "no recent",
    "rss parse failed",
    "bad request",
    "register at https://",
)


def get_analyzer() -> ThreatAnalyzer:
    global _analyzer
    if _analyzer is None:
        _analyzer = ThreatAnalyzer()
    return _analyzer


def _is_feed_error(raw_text: str) -> bool:
    # Only scan a short prefix — error messages are always brief; real feed data
    # runs thousands of chars and contains words like "unauthorized" legitimately.
    lower = raw_text[:400].lower()
    return any(indicator in lower for indicator in _ERROR_INDICATORS)


def _error_card(message: str, title: str = "Feed Error") -> str:
    return (
        f'<div class="error-card">'
        f'<h3>{title}</h3>'
        f'<p>{message}</p>'
        f'</div>'
    )


def _api_key_set() -> bool:
    return bool(os.environ.get("ANTHROPIC_API_KEY", "").strip())


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------

@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    from threatlens.db.actor_tracker import ThreatActorTracker
    stats      = db.stats()
    reports    = db.all(limit=10)
    tracker    = ThreatActorTracker(db)
    top_actors = tracker.list_actors(sort_by="report_count")[:5]
    return templates.TemplateResponse(request, "index.html", {
        "stats":       stats,
        "reports":     reports,
        "feeds":       list(FEED_REGISTRY.keys()),
        "top_actors":  top_actors,
        "actor_count": len(top_actors),
        "feed_count":  len(FEED_REGISTRY),
        "api_key_set": _api_key_set(),
    })


@app.get("/api/key-status")
async def api_key_status():
    return {"api_key_set": _api_key_set()}


@app.get("/api/stats-html", response_class=HTMLResponse)
async def stats_html(request: Request):
    from threatlens.db.actor_tracker import ThreatActorTracker
    stats      = db.stats()
    tracker    = ThreatActorTracker(db)
    top_actors = tracker.list_actors(sort_by="report_count")
    return templates.TemplateResponse(request, "partials/stats_cards.html", {
        "stats":       stats,
        "actor_count": len(top_actors),
        "feed_count":  len(FEED_REGISTRY),
    })


@app.get("/api/history-html", response_class=HTMLResponse)
async def history_html(request: Request):
    reports = db.all(limit=10)
    return templates.TemplateResponse(request, "partials/recent_analyses.html", {
        "reports": reports,
    })


@app.post("/analyze", response_class=HTMLResponse)
async def analyze(request: Request):
    form    = await request.form()
    text    = str(form.get("text", ""))
    source  = str(form.get("source", "dashboard"))
    use_llm = form.get("use_llm", "on") == "on"

    if len(text.strip()) < 10:
        return HTMLResponse(_error_card("Please provide at least 10 characters of text.", "Input Error"))

    analyzer = get_analyzer()

    try:
        if use_llm:
            try:
                report = await asyncio.wait_for(
                    asyncio.to_thread(analyzer.analyze, text=text, source=source),
                    timeout=90,
                )
            except asyncio.TimeoutError:
                report = await asyncio.to_thread(
                    analyzer.analyze_without_llm, text=text, source=source
                )
                report.summary = (
                    "AI analysis timed out. Showing IOC extraction and ATT&CK mapping only. "
                    + (report.summary or "")
                ).strip()
        else:
            report = await asyncio.to_thread(
                analyzer.analyze_without_llm, text=text, source=source
            )
    except Exception as e:
        return HTMLResponse(_error_card(str(e), "Analysis Error"))

    db.save(report)

    resp = templates.TemplateResponse(request, "partials/report_card.html", {
        "report":   report,
        "markdown": to_markdown(report),
    })
    resp.headers["HX-Trigger"] = "refreshStats"
    return resp


@app.post("/feed/{feed_name}", response_class=HTMLResponse)
async def fetch_feed(request: Request, feed_name: str):
    feed_cls = FEED_REGISTRY.get(feed_name)
    if feed_cls is None:
        return HTMLResponse(_error_card(f"Unknown feed: {feed_name}"))

    try:
        feed   = feed_cls()
        result = await asyncio.to_thread(feed.fetch)
    except Exception as e:
        return HTMLResponse(_error_card(str(e), f"Feed Error: {feed_name}"))

    raw = result.raw_text or ""
    if not raw or _is_feed_error(raw):
        return HTMLResponse(_error_card(raw or "Feed returned no data.", f"Feed Error: {feed_name}"))

    analyzer = get_analyzer()
    try:
        try:
            report = await asyncio.wait_for(
                asyncio.to_thread(analyzer.analyze, text=raw, source=f"feed:{feed_name}"),
                timeout=90,
            )
        except asyncio.TimeoutError:
            report = await asyncio.to_thread(
                analyzer.analyze_without_llm, text=raw, source=f"feed:{feed_name}"
            )
            report.summary = (
                "AI analysis timed out. Showing IOC extraction and ATT&CK mapping only. "
                + (report.summary or "")
            ).strip()
    except Exception as e:
        return HTMLResponse(_error_card(str(e), f"Analysis Error: {feed_name}"))

    db.save(report)

    resp = templates.TemplateResponse(request, "partials/report_card.html", {
        "report":   report,
        "markdown": to_markdown(report),
    })
    resp.headers["HX-Trigger"] = "refreshStats"
    return resp


@app.get("/reports/{report_id}", response_class=HTMLResponse)
async def get_report(request: Request, report_id: str):
    report = db.get(report_id)
    if report is None:
        return HTMLResponse(_error_card("Report not found."), status_code=404)

    return templates.TemplateResponse(request, "report_detail.html", {
        "report":   report,
        "markdown": to_markdown(report),
    })


@app.get("/api/stats")
async def api_stats():
    return db.stats()


# ---------------------------------------------------------------------------
# PDF export
# ---------------------------------------------------------------------------

@app.get("/reports/{report_id}/pdf")
async def export_pdf(report_id: str):
    report = db.get(report_id)
    if report is None:
        return HTMLResponse(_error_card("Report not found."), status_code=404)

    try:
        pdf_bytes = await asyncio.to_thread(generate_pdf, report)
    except Exception as e:
        return HTMLResponse(_error_card(str(e), "PDF Export Error"))

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="threatlens_{report_id}.pdf"'},
    )


# ---------------------------------------------------------------------------
# DOCX export
# ---------------------------------------------------------------------------

@app.get("/reports/{report_id}/docx")
async def export_docx(report_id: str):
    report = db.get(report_id)
    if report is None:
        return HTMLResponse(_error_card("Report not found."), status_code=404)

    try:
        from threatlens.output.docx_exporter import generate_docx
        docx_bytes = await asyncio.to_thread(generate_docx, report)
    except ImportError:
        return HTMLResponse(
            _error_card("python-docx not installed. Run: pip install python-docx", "Export Error"),
            status_code=503,
        )
    except Exception as e:
        return HTMLResponse(_error_card(str(e), "DOCX Export Error"))

    return Response(
        content=docx_bytes,
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        headers={"Content-Disposition": f'attachment; filename="threatlens_{report_id}.docx"'},
    )


# ---------------------------------------------------------------------------
# Detection Rules (YARA + Sigma)
# ---------------------------------------------------------------------------

@app.get("/reports/{report_id}/rules", response_class=HTMLResponse)
async def rules_page(request: Request, report_id: str):
    report = db.get(report_id)
    if report is None:
        return HTMLResponse(_error_card("Report not found."), status_code=404)

    try:
        from threatlens.rules import generate_yara, generate_sigma
        yara_content  = generate_yara(report)
        sigma_content = generate_sigma(report)
    except Exception as e:
        return HTMLResponse(_error_card(str(e), "Rules Error"))

    yara_rules  = yara_content.count("\nrule ")
    sigma_rules = sigma_content.count("\ntitle:")

    return templates.TemplateResponse(request, "rules.html", {
        "report":        report,
        "yara_content":  yara_content,
        "sigma_content": sigma_content,
        "yara_rules":    yara_rules,
        "sigma_rules":   sigma_rules,
    })


@app.get("/reports/{report_id}/rules/yara")
async def download_yara(report_id: str):
    report = db.get(report_id)
    if report is None:
        return HTMLResponse(_error_card("Report not found."), status_code=404)

    from threatlens.rules import generate_yara
    yara_text = generate_yara(report)

    return Response(
        content=yara_text.encode(),
        media_type="text/plain",
        headers={"Content-Disposition": f'attachment; filename="threatlens_{report_id}.yar"'},
    )


@app.get("/reports/{report_id}/rules/sigma")
async def download_sigma(report_id: str):
    report = db.get(report_id)
    if report is None:
        return HTMLResponse(_error_card("Report not found."), status_code=404)

    from threatlens.rules import generate_sigma
    sigma_text = generate_sigma(report)

    return Response(
        content=sigma_text.encode(),
        media_type="text/plain",
        headers={"Content-Disposition": f'attachment; filename="threatlens_{report_id}_sigma.yaml"'},
    )


# ---------------------------------------------------------------------------
# Correlation
# ---------------------------------------------------------------------------

@app.get("/correlation", response_class=HTMLResponse)
async def correlation(request: Request):
    all_reports = db.all()
    if len(all_reports) < 2:
        return templates.TemplateResponse(request, "correlation.html", {
            "pairs":         [],
            "total_reports": len(all_reports),
            "message":       "Need at least 2 reports to correlate. Analyse some text first.",
        })

    tech_to_reports: dict[str, list[str]] = {}
    for report in all_reports:
        for tech in report.attck_techniques:
            key = f"{tech.technique_id} — {tech.name}"
            tech_to_reports.setdefault(key, [])
            label = f"{report.id} ({report.source})"
            if label not in tech_to_reports[key]:
                tech_to_reports[key].append(label)

    shared = [
        {"technique": k, "reports": v, "count": len(v)}
        for k, v in tech_to_reports.items()
        if len(v) >= 2
    ]
    shared.sort(key=lambda x: x["count"], reverse=True)

    from itertools import combinations
    pair_map: dict[tuple, set] = {}
    for report_a, report_b in combinations(all_reports, 2):
        ids_a   = {t.technique_id for t in report_a.attck_techniques}
        ids_b   = {t.technique_id for t in report_b.attck_techniques}
        overlap = ids_a & ids_b
        if overlap:
            pair_map[(report_a.id, report_b.id)] = overlap

    pairs = [
        {
            "id_a": a, "id_b": b,
            "label_a": next(
                (f"{r.id} · {r.source}" for r in all_reports if r.id == a), a
            ),
            "label_b": next(
                (f"{r.id} · {r.source}" for r in all_reports if r.id == b), b
            ),
            "shared_ids": sorted(techs),
            "count":      len(techs),
        }
        for (a, b), techs in sorted(pair_map.items(), key=lambda x: -len(x[1]))
    ]

    return templates.TemplateResponse(request, "correlation.html", {
        "pairs":             pairs,
        "shared_techniques": shared,
        "total_reports":     len(all_reports),
        "message":           None,
    })


# ---------------------------------------------------------------------------
# IOC Cross-Report Correlation
# ---------------------------------------------------------------------------

@app.get("/ioc-correlation", response_class=HTMLResponse)
async def ioc_correlation(request: Request):
    total = db.count()
    if total < 2:
        return templates.TemplateResponse(request, "ioc_correlation.html", {
            "overlaps":      [],
            "total_reports": total,
            "message":       "Need at least 2 reports to find IOC overlap.",
        })

    overlaps = db.ioc_correlation(min_reports=2)

    return templates.TemplateResponse(request, "ioc_correlation.html", {
        "overlaps":      overlaps,
        "total_reports": total,
        "message":       None,
    })


# ---------------------------------------------------------------------------
# History + Actors
# ---------------------------------------------------------------------------

@app.get("/history", response_class=HTMLResponse)
async def history(request: Request, severity: str = ""):
    reports = db.all(limit=500)
    if severity:
        reports = [r for r in reports if r.severity.value == severity]
    return templates.TemplateResponse(request, "history.html", {
        "reports":         reports,
        "severity_filter": severity,
    })


@app.get("/actors", response_class=HTMLResponse)
async def actors_page(request: Request):
    from threatlens.db.actor_tracker import ThreatActorTracker
    tracker     = ThreatActorTracker(db)
    actors_list = tracker.list_actors(sort_by="report_count")
    return templates.TemplateResponse(request, "actors.html", {
        "actors":  actors_list,
        "total":   len(actors_list),
        "message": None if actors_list else "No threat actors identified yet. Run analysis to extract actors.",
    })


@app.get("/actors/{name_lower:path}", response_class=HTMLResponse)
async def actor_detail(request: Request, name_lower: str):
    from threatlens.db.actor_tracker import ThreatActorTracker
    tracker = ThreatActorTracker(db)
    profile = tracker.get_actor_profile(name_lower)
    if profile is None:
        profile = db.get_actor_profile(name_lower)
    if profile is None:
        return HTMLResponse(_error_card("Actor not found."), status_code=404)

    heatmap_b64 = None
    if profile.get("techniques"):
        try:
            import base64, io
            from threatlens.models import ATTCKTechnique, ThreatReport, Severity, ThreatCategory
            from threatlens.output.charts import generate_attck_heatmap
            dummy = ThreatReport(
                id="actor", title=profile["name"], source="actor_profile",
                severity=Severity.INFO, category=ThreatCategory.UNKNOWN,
                attck_techniques=[
                    ATTCKTechnique(
                        technique_id=t["technique_id"],
                        name=t["technique_id"],
                        tactic=t["tactic"],
                    )
                    for t in profile["techniques"][:30]
                ],
            )
            png_bytes   = generate_attck_heatmap(dummy)
            heatmap_b64 = base64.b64encode(png_bytes).decode()
        except Exception:
            pass

    return templates.TemplateResponse(request, "actor_detail.html", {
        "actor":       profile,
        "heatmap_b64": heatmap_b64,
    })


# ---------------------------------------------------------------------------
# IOC Search
# ---------------------------------------------------------------------------

@app.get("/search", response_class=HTMLResponse)
async def search(request: Request, q: str = ""):
    if not q.strip():
        return templates.TemplateResponse(request, "search.html", {
            "q": "", "results": [], "message": None,
        })

    query       = q.strip().lower()
    ioc_ids     = set(db.search_iocs(query))
    tech_ids    = set(db.search_techniques(query))
    all_hit_ids = ioc_ids | tech_ids

    results = []
    for rid in all_hit_ids:
        report = db.get(rid)
        if report is None:
            continue
        matched_iocs = [
            ioc for ioc in report.iocs
            if query in ioc.value.lower() or query in ioc.ioc_type.value
        ]
        matched_techs = [
            t for t in report.attck_techniques
            if query in t.technique_id.lower()
            or query in t.name.lower()
            or query in t.tactic.lower()
        ]
        if matched_iocs or matched_techs:
            results.append({
                "report":        report,
                "matched_iocs":  matched_iocs,
                "matched_techs": matched_techs,
            })

    return templates.TemplateResponse(request, "search.html", {
        "q":       q,
        "results": results,
        "message": f"No results for '{q}'." if not results else None,
    })
