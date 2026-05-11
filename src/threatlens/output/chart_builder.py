"""matplotlib chart generation for ThreatLens reports.

matplotlib must use the Agg backend (no display) — this module sets it
at import time before any other matplotlib code runs.
"""

from __future__ import annotations

import io

import matplotlib
matplotlib.use("Agg")  # Must be called before pyplot import

import matplotlib.pyplot as plt
import matplotlib.patches as mpatches

from threatlens.models import ThreatReport

# Dark palette matching the ThreatLens dashboard
_BG       = "#0d0d0d"
_PANEL    = "#1a1a1a"
_CYAN     = "#00d4aa"
_TEXT     = "#dcdcdc"
_DIM      = "#888888"
_SEV_COLS = {
    "critical": "#dc3232",
    "high":     "#f06420",
    "medium":   "#d2aa14",
    "low":      "#50a0e0",
    "info":     "#888888",
}
_IOC_COLS = [
    "#00d4aa", "#f06420", "#dc3232", "#50a0e0", "#d2aa14",
    "#c864a0", "#64a0c8", "#a0c864", "#c8a064", "#888888",
]


def _fig_defaults() -> tuple[plt.Figure, plt.Axes]:
    fig, ax = plt.subplots(figsize=(6, 3.5))
    fig.patch.set_facecolor(_BG)
    ax.set_facecolor(_PANEL)
    for spine in ax.spines.values():
        spine.set_edgecolor(_DIM)
    ax.tick_params(colors=_TEXT, labelsize=8)
    ax.xaxis.label.set_color(_TEXT)
    ax.yaxis.label.set_color(_TEXT)
    return fig, ax


def _to_png(fig: plt.Figure) -> io.BytesIO:
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=120, bbox_inches="tight",
                facecolor=fig.get_facecolor())
    plt.close(fig)
    buf.seek(0)
    return buf


# ── Public API ────────────────────────────────────────────────────────────────

def build_ioc_pie(report: ThreatReport) -> io.BytesIO | None:
    """Pie chart of IOC types. Returns None if no IOCs."""
    if not report.iocs:
        return None

    counts: dict[str, int] = {}
    for ioc in report.iocs:
        counts[ioc.ioc_type.value] = counts.get(ioc.ioc_type.value, 0) + 1

    labels = list(counts.keys())
    sizes  = list(counts.values())
    colors = [_IOC_COLS[i % len(_IOC_COLS)] for i in range(len(labels))]

    fig, ax = plt.subplots(figsize=(5, 3.5))
    fig.patch.set_facecolor(_BG)
    ax.set_facecolor(_BG)

    wedges, texts, autotexts = ax.pie(
        sizes,
        labels=None,
        colors=colors,
        autopct="%1.0f%%",
        startangle=140,
        pctdistance=0.75,
        wedgeprops={"linewidth": 0.5, "edgecolor": _BG},
    )
    for at in autotexts:
        at.set_color(_BG)
        at.set_fontsize(7)

    ax.legend(
        handles=[mpatches.Patch(color=c, label=l) for c, l in zip(colors, labels)],
        loc="center left",
        bbox_to_anchor=(1, 0.5),
        fontsize=7,
        facecolor=_PANEL,
        edgecolor=_DIM,
        labelcolor=_TEXT,
    )
    ax.set_title("IOC Type Distribution", color=_CYAN, fontsize=9, pad=6)

    return _to_png(fig)


def build_tactic_bar(report: ThreatReport) -> io.BytesIO | None:
    """Horizontal bar chart of ATT&CK tactic coverage. Returns None if no techniques."""
    if not report.attck_techniques:
        return None

    counts: dict[str, int] = {}
    for t in report.attck_techniques:
        counts[t.tactic] = counts.get(t.tactic, 0) + 1

    # Sort by count desc
    items  = sorted(counts.items(), key=lambda x: x[1])
    labels = [i[0] for i in items]
    values = [i[1] for i in items]
    colors = [_CYAN] * len(labels)

    fig, ax = _fig_defaults()
    fig.set_size_inches(6, max(2.5, 0.35 * len(labels) + 1))

    bars = ax.barh(labels, values, color=colors, height=0.6)
    ax.bar_label(bars, fmt="%d", padding=3, color=_TEXT, fontsize=7)
    ax.set_xlabel("Technique Count", color=_TEXT, fontsize=8)
    ax.set_title("MITRE ATT&CK Tactic Coverage", color=_CYAN, fontsize=9)
    ax.tick_params(axis="y", labelsize=7)
    ax.set_xlim(0, max(values) * 1.25)
    ax.grid(axis="x", color=_DIM, linewidth=0.4, alpha=0.5)

    return _to_png(fig)
