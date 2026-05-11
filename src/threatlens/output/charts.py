"""Matplotlib chart generators for ThreatLens reports.

All functions accept an optional ``white_bg`` parameter.  When True the chart
uses a white background suitable for embedding in PDF/DOCX.  The default dark
theme is used for dashboard display.

DPI: 200 for crisp rendering in PDF/DOCX (was 150).
"""

from __future__ import annotations

import io
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING

import matplotlib
matplotlib.use("Agg")

import matplotlib.patches as patches
import matplotlib.pyplot as plt
import matplotlib.ticker as ticker

from threatlens.models import ThreatReport

if TYPE_CHECKING:
    from threatlens.db.database import ReportDB

# ── Dark theme ────────────────────────────────────────────────
_D_BG    = "#111827"
_D_PANEL = "#1e2a3a"
_D_CYAN  = "#22d3ee"
_D_TEXT  = "#e2e8f0"
_D_DIM   = "#64748b"
_D_GRID  = "#1e2a3a"

# ── Light theme (PDF/DOCX) ────────────────────────────────────
_L_BG    = "#ffffff"
_L_PANEL = "#f8f9fa"
_L_CYAN  = "#0891b2"
_L_TEXT  = "#111827"
_L_DIM   = "#6b7280"
_L_GRID  = "#e5e7eb"

_SEV_COLORS = {
    "critical": "#ef4444",
    "high":     "#f97316",
    "medium":   "#f59e0b",
    "low":      "#3b82f6",
    "info":     "#6b7280",
}

_IOC_PALETTE = [
    "#22d3ee", "#f97316", "#ef4444", "#3b82f6", "#f59e0b",
    "#a855f7", "#10b981", "#ec4899", "#84cc16", "#6b7280",
]

_TACTIC_ORDER = [
    "Reconnaissance", "Resource Development", "Initial Access", "Execution",
    "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
    "Discovery", "Lateral Movement", "Collection", "Command and Control",
    "Exfiltration", "Impact",
]


def _theme(white_bg: bool) -> dict:
    if white_bg:
        return dict(bg=_L_BG, panel=_L_PANEL, cyan=_L_CYAN,
                    text=_L_TEXT, dim=_L_DIM, grid=_L_GRID)
    return dict(bg=_D_BG, panel=_D_PANEL, cyan=_D_CYAN,
                text=_D_TEXT, dim=_D_DIM, grid=_D_GRID)


def _base_fig(w: float = 7, h: float = 4, white_bg: bool = False):
    t = _theme(white_bg)
    fig, ax = plt.subplots(figsize=(w, h))
    fig.patch.set_facecolor(t["bg"])
    ax.set_facecolor(t["bg"])
    for spine in ax.spines.values():
        spine.set_edgecolor(t["panel"])
    ax.tick_params(colors=t["text"], labelsize=8)
    ax.xaxis.label.set_color(t["text"])
    ax.yaxis.label.set_color(t["text"])
    ax.grid(color=t["grid"], linewidth=0.5, alpha=0.6)
    return fig, ax, t


def _save(fig: plt.Figure, dpi: int = 200) -> bytes:
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=dpi, bbox_inches="tight",
                facecolor=fig.get_facecolor())
    plt.close(fig)
    buf.seek(0)
    return buf.read()


def _no_data_chart(msg: str = "No data available", white_bg: bool = False) -> bytes:
    t = _theme(white_bg)
    fig, ax = plt.subplots(figsize=(5, 2))
    fig.patch.set_facecolor(t["bg"])
    ax.set_facecolor(t["bg"])
    ax.text(0.5, 0.5, msg, ha="center", va="center",
            color=t["dim"], fontsize=10, transform=ax.transAxes)
    ax.axis("off")
    return _save(fig)


# ── 1. Severity donut ─────────────────────────────────────────

def generate_severity_pie(reports: list[ThreatReport], white_bg: bool = False) -> bytes:
    """Donut chart of severity distribution across multiple reports."""
    if not reports:
        return _no_data_chart("No reports to chart", white_bg)

    counts: dict[str, int] = {}
    for r in reports:
        sev = r.severity.value
        counts[sev] = counts.get(sev, 0) + 1

    labels  = list(counts.keys())
    sizes   = list(counts.values())
    colors  = [_SEV_COLORS.get(lbl, _L_DIM) for lbl in labels]
    t       = _theme(white_bg)

    fig, ax = plt.subplots(figsize=(6, 4))
    fig.patch.set_facecolor(t["bg"])
    ax.set_facecolor(t["bg"])

    wedges, _, autotexts = ax.pie(
        sizes,
        labels=None,
        colors=colors,
        autopct="%1.0f%%",
        startangle=140,
        pctdistance=0.78,
        wedgeprops={"linewidth": 2, "edgecolor": t["bg"], "width": 0.55},
    )
    for at in autotexts:
        at.set_color("white" if not white_bg else t["text"])
        at.set_fontsize(8)
        at.set_fontweight("bold")

    total = sum(sizes)
    ax.text(0, 0, str(total), ha="center", va="center",
            fontsize=14, fontweight="bold", color=t["cyan"])
    ax.text(0, -0.25, "total", ha="center", va="center",
            fontsize=7, color=t["dim"])

    ax.legend(
        handles=[patches.Patch(color=c, label=l.upper()) for c, l in zip(colors, labels)],
        loc="center left",
        bbox_to_anchor=(1.0, 0.5),
        fontsize=8,
        facecolor=t["panel"],
        edgecolor=t["dim"],
        labelcolor=t["text"],
    )
    ax.set_title("Severity Distribution", color=t["cyan"], fontsize=11,
                 fontweight="bold", pad=10)
    plt.tight_layout()
    return _save(fig)


# ── 2. IOC bar chart ──────────────────────────────────────────

def generate_ioc_bar_chart(report: ThreatReport, white_bg: bool = False) -> bytes:
    """Horizontal bar chart of IOC count by type, sorted descending."""
    if not report.iocs:
        return _no_data_chart("No IOCs in this report", white_bg)

    counts: dict[str, int] = {}
    for ioc in report.iocs:
        t_name = ioc.ioc_type.value
        counts[t_name] = counts.get(t_name, 0) + 1

    # Sort descending so largest bar is at the top visually (barh reverses)
    items  = sorted(counts.items(), key=lambda x: x[1])
    labels = [i[0] for i in items]
    values = [i[1] for i in items]

    fig_h = max(3, len(labels) * 0.5 + 1.2)
    fig, ax, th = _base_fig(w=7, h=fig_h, white_bg=white_bg)
    ax.grid(axis="x", color=th["grid"], linewidth=0.5, alpha=0.6)
    ax.grid(axis="y", visible=False)

    bar_colors = [_IOC_PALETTE[i % len(_IOC_PALETTE)] for i in range(len(labels))]
    bars = ax.barh(labels, values, color=bar_colors, height=0.6,
                   edgecolor=th["bg"], linewidth=0.8)

    max_val = max(values) if values else 1
    for bar, val in zip(bars, values):
        label_x = bar.get_width() - 0.3 if bar.get_width() > max_val * 0.25 else bar.get_width() + 0.1
        label_color = "white" if bar.get_width() > max_val * 0.25 else th["text"]
        ax.text(label_x, bar.get_y() + bar.get_height() / 2,
                str(val), va="center", ha="right" if bar.get_width() > max_val * 0.25 else "left",
                color=label_color, fontsize=8, fontweight="bold")

    ax.set_xlabel("Count", color=th["text"], fontsize=9)
    ax.set_title("IOC Type Distribution", color=th["cyan"], fontsize=11,
                 fontweight="bold", pad=8)
    ax.set_xlim(0, max_val * 1.25)
    ax.tick_params(axis="y", labelsize=8, labelcolor=th["text"])

    plt.tight_layout()
    return _save(fig)


# ── 3. ATT&CK heatmap ─────────────────────────────────────────

def generate_attck_heatmap(report: ThreatReport, white_bg: bool = False) -> bytes:
    """Heatmap-style grid: tactics as column headers, techniques as cells.

    Layout is wider (uses full available width) with tactic labels on top
    and technique IDs + abbreviated names in filled cells.
    Cell color varies orange→red based on row position (frequency proxy).
    """
    if not report.attck_techniques:
        return _no_data_chart("No ATT&CK techniques mapped", white_bg)

    th = _theme(white_bg)

    by_tactic: dict[str, list] = defaultdict(list)
    for t in report.attck_techniques:
        by_tactic[t.tactic].append(t)

    present = [t for t in _TACTIC_ORDER if t in by_tactic]
    for t in sorted(by_tactic.keys()):
        if t not in present:
            present.append(t)

    n_cols   = len(present)
    max_rows = max(len(by_tactic[t]) for t in present)

    COL_W    = max(1.8, 10.0 / n_cols)
    ROW_H    = 0.44
    HEADER_H = 1.05
    GAP      = 0.04

    fig_w = n_cols * COL_W + 0.8
    fig_h = max_rows * ROW_H + HEADER_H + 0.7

    fig, ax = plt.subplots(figsize=(fig_w, fig_h))
    fig.patch.set_facecolor(th["bg"])
    ax.set_facecolor(th["bg"])

    ax.set_xlim(0, n_cols)
    ax.set_ylim(0, max_rows + 1)
    ax.axis("off")

    HEADER_BG     = "#1e3a5f" if not white_bg else "#1e40af"
    HEADER_BORDER = th["cyan"]
    CELL_A        = "#f97316"
    CELL_B        = "#ef4444"
    CELL_C        = "#dc2626"
    EMPTY_CELL    = "#1e2a3a" if not white_bg else "#f1f5f9"

    for col_i, tactic in enumerate(present):
        techs = by_tactic[tactic]

        # Tactic header cell
        hdr = patches.FancyBboxPatch(
            (col_i + GAP, max_rows + GAP),
            1.0 - 2 * GAP, 1.0 - 2 * GAP,
            boxstyle="round,pad=0.02",
            facecolor=HEADER_BG,
            edgecolor=HEADER_BORDER,
            linewidth=1.5,
        )
        ax.add_patch(hdr)

        words = tactic.split()
        if len(words) > 2:
            label = "\n".join([" ".join(words[:2]), " ".join(words[2:])])
        else:
            label = "\n".join(words) if len(tactic) > 12 else tactic

        ax.text(col_i + 0.5, max_rows + 0.5, label,
                ha="center", va="center",
                fontsize=max(4.5, 6.5 - n_cols * 0.1),
                color=th["cyan"], fontweight="bold", linespacing=1.15)

        # Technique cells
        for row_i, tech in enumerate(techs):
            y = max_rows - row_i - 1
            frac = row_i / max(len(techs) - 1, 1) if len(techs) > 1 else 0
            # Gradient: orange (frac=0) → deep red (frac=1)
            r = int(0xf9 + frac * (0xdc - 0xf9))
            g = int(0x73 + frac * (0x26 - 0x73))
            b = int(0x16 + frac * (0x26 - 0x16))
            cell_color = f"#{r:02x}{g:02x}{b:02x}"

            rect = patches.FancyBboxPatch(
                (col_i + GAP, y + GAP),
                1.0 - 2 * GAP, 1.0 - 2 * GAP,
                boxstyle="round,pad=0.02",
                facecolor=cell_color,
                edgecolor="#7c2d12",
                linewidth=0.7,
            )
            ax.add_patch(rect)

            fs_id   = max(4.5, 6.0 - n_cols * 0.08)
            fs_name = max(3.5, 4.5 - n_cols * 0.05)
            ax.text(col_i + 0.5, y + 0.62, tech.technique_id,
                    ha="center", va="center",
                    fontsize=fs_id, color="white", fontweight="bold")
            short = (tech.name[:13] + "…") if len(tech.name) > 13 else tech.name
            ax.text(col_i + 0.5, y + 0.28, short,
                    ha="center", va="center",
                    fontsize=fs_name, color="#fef3c7")

        # Empty cells
        for row_i in range(len(techs), max_rows):
            y = max_rows - row_i - 1
            empty = patches.FancyBboxPatch(
                (col_i + GAP, y + GAP),
                1.0 - 2 * GAP, 1.0 - 2 * GAP,
                boxstyle="round,pad=0.02",
                facecolor=EMPTY_CELL,
                edgecolor="#0d1117" if not white_bg else "#e2e8f0",
                linewidth=0.4,
            )
            ax.add_patch(empty)

    ax.set_title("MITRE ATT&CK Technique Matrix", color=th["text"],
                 fontsize=10, fontweight="bold", pad=8)

    plt.tight_layout(pad=0.4)
    return _save(fig, dpi=200)


# ── 4. Timeline ───────────────────────────────────────────────

def generate_timeline(reports: list[ThreatReport], white_bg: bool = False) -> bytes:
    if not reports:
        return _no_data_chart("No reports for timeline", white_bg)

    sorted_reports = sorted(reports, key=lambda r: r.timestamp)
    timestamps = [r.timestamp for r in sorted_reports]
    severities = [r.severity.value for r in sorted_reports]
    colors     = [_SEV_COLORS.get(s, _L_DIM) for s in severities]
    y_vals     = list(range(len(sorted_reports)))

    fig, ax, th = _base_fig(w=9, h=max(3, len(reports) * 0.3 + 2), white_bg=white_bg)
    ax.grid(axis="x", color=th["grid"], linewidth=0.4, alpha=0.5)
    ax.grid(axis="y", visible=False)

    ax.scatter(timestamps, y_vals, c=colors, s=80, zorder=5,
               edgecolors=th["bg"], linewidths=0.8)

    for i, (ts, r) in enumerate(zip(timestamps, sorted_reports)):
        short = (r.title[:30] + "…") if len(r.title) > 30 else r.title
        ax.text(ts, i + 0.15, short, fontsize=6.5, color=th["text"], va="bottom")

    ax.set_yticks([])
    ax.set_xlabel("Date / Time", color=th["text"], fontsize=9)
    ax.set_title("Threat Activity Timeline", color=th["cyan"],
                 fontsize=11, fontweight="bold", pad=8)

    legend_patches = [
        patches.Patch(color=c, label=s.upper())
        for s, c in _SEV_COLORS.items()
        if s in severities
    ]
    if legend_patches:
        ax.legend(handles=legend_patches, loc="upper left",
                  fontsize=7, facecolor=th["panel"], edgecolor=th["dim"],
                  labelcolor=th["text"])

    fig.autofmt_xdate(rotation=30, ha="right")
    plt.tight_layout()
    return _save(fig)


# ── 5. IOC trend ──────────────────────────────────────────────

def generate_ioc_trend(db: "ReportDB", days: int = 30, white_bg: bool = False) -> bytes:
    try:
        all_reports = db.all(limit=500)
    except Exception:
        return _no_data_chart("Could not query database", white_bg)

    if not all_reports:
        return _no_data_chart("No reports in database", white_bg)

    now    = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=days)

    daily: dict[str, int] = {}
    for r in all_reports:
        ts = r.timestamp
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        if ts >= cutoff:
            day_key = ts.strftime("%Y-%m-%d")
            daily[day_key] = daily.get(day_key, 0) + len(r.iocs)

    if not daily:
        return _no_data_chart(f"No data in the last {days} days", white_bg)

    all_dates: list[str] = []
    current = cutoff
    while current <= now:
        all_dates.append(current.strftime("%Y-%m-%d"))
        current += timedelta(days=1)

    x_dates = [datetime.strptime(d, "%Y-%m-%d") for d in all_dates]
    y_vals  = [daily.get(d, 0) for d in all_dates]

    fig, ax, th = _base_fig(w=9, h=4, white_bg=white_bg)
    ax.grid(axis="y", color=th["grid"], linewidth=0.5, alpha=0.6)

    ax.plot(x_dates, y_vals, color=th["cyan"], linewidth=1.8, marker="o",
            markersize=4, markerfacecolor=th["cyan"], markeredgecolor=th["bg"])
    ax.fill_between(x_dates, y_vals, alpha=0.12, color=th["cyan"])

    ax.set_xlabel("Date", color=th["text"], fontsize=9)
    ax.set_ylabel("IOC Count", color=th["text"], fontsize=9)
    ax.set_title(f"IOC Activity — Last {days} Days", color=th["cyan"],
                 fontsize=11, fontweight="bold", pad=8)
    ax.yaxis.set_major_locator(ticker.MaxNLocator(integer=True))

    fig.autofmt_xdate(rotation=30, ha="right")
    plt.tight_layout()
    return _save(fig)
