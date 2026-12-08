"""Reusable Plotly chart builders (used by notebooks and the dashboard; no business logic here).

Each function answers one analytical question and returns a ``plotly.graph_objects.Figure``.
Color semantics: Critical red, High orange, Medium yellow, Low green, Unclassified gray.
"""
from __future__ import annotations

from typing import Optional, Sequence

import numpy as np
import pandas as pd
import plotly.graph_objects as go
import plotly.io as pio

RISK_COLORS = {"Critical": "#EF4444", "High": "#F97316", "Medium": "#FACC15", "Low": "#22C55E",
               "Unclassified": "#9CA3AF"}
RISK_ORDER = ["Critical", "High", "Medium", "Low", "Unclassified"]
KEV_COLORS = {"In KEV": "#EF4444", "Not in KEV": "#4C9AFF", "KEV status unknown": "#9CA3AF"}
ACCENTS = {"blue": "#4C9AFF", "cyan": "#22D3EE", "violet": "#8B5CF6", "orange": "#FB923C"}
BG, SURFACE, TEXT, GRID = "#0B1026", "#141B3A", "#E6EAF5", "#2A3358"


def register_plotly_template() -> None:
    """Register the dark-navy template as ``cri_dark``."""
    pio.templates["cri_dark"] = go.layout.Template(layout=go.Layout(
        paper_bgcolor=BG, plot_bgcolor=SURFACE, font=dict(color=TEXT, family="Inter, Segoe UI, sans-serif"),
        colorway=[ACCENTS["blue"], ACCENTS["cyan"], ACCENTS["violet"], ACCENTS["orange"], "#22C55E", "#FACC15"],
        xaxis=dict(gridcolor=GRID, zerolinecolor=GRID), yaxis=dict(gridcolor=GRID, zerolinecolor=GRID),
        legend=dict(bgcolor="rgba(0,0,0,0)"), margin=dict(l=50, r=20, t=60, b=50)))


def _base(fig: go.Figure, title: str, xtitle: str = "", ytitle: str = "") -> go.Figure:
    register_plotly_template()
    fig.update_layout(template="cri_dark", title=dict(text=title, x=0.01), xaxis_title=xtitle, yaxis_title=ytitle)
    return fig


SEVERITY_ORDER = ["No CVSS", "None", "Low", "Medium", "High", "Critical"]


def cvss_severity_band(cvss: pd.Series) -> pd.Series:
    """CVSS v3 qualitative bands (None 0.0, Low 0.1-3.9, Medium 4.0-6.9, High 7.0-8.9, Critical 9.0-10.0).

    Missing CVSS becomes 'No CVSS' (it is not 'None' severity). This is the official CVSS scale, not
    the experimental Cyber Risk Score category.
    """
    num = pd.to_numeric(cvss, errors="coerce")
    band = pd.cut(num, [-0.001, 0.0, 3.9, 6.9, 8.9, 10.0], labels=SEVERITY_ORDER[1:]).astype(object)
    band[num.isna()] = "No CVSS"
    return pd.Series(pd.Categorical(band, categories=SEVERITY_ORDER, ordered=True), index=cvss.index)


def kev_label(is_kev: pd.Series) -> pd.Series:
    """Map nullable boolean to readable labels (unknown stays unknown, never 'Not in KEV')."""
    return is_kev.map({True: "In KEV", False: "Not in KEV"}).fillna("KEV status unknown")


def hist_cvss(df: pd.DataFrame, title: str = "CVSS base score distribution") -> go.Figure:
    """How is technical severity distributed (primary CVSS only)?"""
    return _base(go.Figure(go.Histogram(x=df["cvss"].dropna(), xbins=dict(start=0, end=10, size=0.5),
                                        marker_color=ACCENTS["blue"])), title, "CVSS score", "CVEs")


def hist_epss(df: pd.DataFrame, title: str = "EPSS probability distribution", log_y: bool = True) -> go.Figure:
    """How skewed is the exploitation probability? (log y reveals the long tail)"""
    fig = go.Figure(go.Histogram(x=df["epss"].dropna(), nbinsx=40, marker_color=ACCENTS["cyan"]))
    _base(fig, title, "EPSS (30-day probability)", "CVEs" + (" (log)" if log_y else ""))
    if log_y:
        fig.update_yaxes(type="log")
    return fig


def scatter_cvss_epss(df: pd.DataFrame, title: str = "CVSS vs EPSS") -> go.Figure:
    """Does technical severity track exploitation probability? Colored by KEV status."""
    d = df.dropna(subset=["cvss", "epss"]).assign(kev=lambda x: kev_label(x["is_kev"]))
    fig = go.Figure()
    for label, color in KEV_COLORS.items():
        s = d[d["kev"] == label]
        if len(s):
            fig.add_trace(go.Scatter(x=s["cvss"], y=s["epss"], mode="markers", name=label, text=s["cve_id"],
                                     marker=dict(color=color, size=7, opacity=0.75)))
    fig.update_yaxes(type="log")
    return _base(fig, title, "CVSS score", "EPSS (log scale)")


def kev_comparison(df: pd.DataFrame, value: str = "epss", title: Optional[str] = None) -> go.Figure:
    """How does a signal differ between KEV and non-KEV CVEs? (unknown KEV status is excluded)"""
    d = df[df["is_kev"].notna()].assign(group=lambda x: kev_label(x["is_kev"]))
    fig = go.Figure()
    for label in ("Not in KEV", "In KEV"):
        s = d.loc[d["group"] == label, value].dropna()
        if len(s):
            fig.add_trace(go.Box(y=s, name=f"{label} (n={len(s)})", marker_color=KEV_COLORS[label],
                                 boxpoints="outliers"))
    if value == "epss":
        fig.update_yaxes(type="log")
    return _base(fig, title or f"{value.upper()} by KEV status", "", value.upper())


def timeline(df: pd.DataFrame, freq: str = "W", title: str = "CVEs published over time") -> go.Figure:
    """How many CVEs are published per period?"""
    s = df.set_index("published").resample(freq).size()
    return _base(go.Figure(go.Bar(x=s.index, y=s.values, marker_color=ACCENTS["violet"])), title, "Publication date", "CVEs")


def cwe_bar(df: pd.DataFrame, top_n: int = 15, title: str = "Most frequent weakness types (CWE)") -> go.Figure:
    """Which weakness classes dominate? (a CVE can list several CWEs)"""
    s = df["cwe"].dropna().str.split(";").explode().value_counts().head(top_n).iloc[::-1]
    return _base(go.Figure(go.Bar(x=s.values, y=s.index, orientation="h", marker_color=ACCENTS["orange"])),
                 title, "CVE count", "CWE")


def risk_hist(scored: pd.DataFrame, col: str = "cyber_risk_score", title: str = "Cyber Risk Score distribution") -> go.Figure:
    """How are experimental scores distributed relative to the category thresholds?"""
    fig = go.Figure(go.Histogram(x=scored[col].dropna(), xbins=dict(start=0, end=100, size=5), marker_color=ACCENTS["blue"]))
    for x in (40, 60, 80):
        fig.add_vline(x=x, line_dash="dot", line_color="#9CA3AF")
    return _base(fig, title, "Score (0-100)", "CVEs")


def risk_category_bar(scored: pd.DataFrame, col: str = "risk_level", title: str = "Experimental risk categories") -> go.Figure:
    """How many CVEs fall in each experimental category (not remediation SLAs)?"""
    counts = scored[col].astype(str).value_counts().reindex(RISK_ORDER, fill_value=0)
    return _base(go.Figure(go.Bar(x=counts.index, y=counts.values, marker_color=[RISK_COLORS[c] for c in counts.index])),
                 title, "Category", "CVEs")


def model_rank_scatter(scored: pd.DataFrame, key_a: str, key_b: str, title: Optional[str] = None) -> go.Figure:
    """How much does the ranking change between two scenarios? (below the diagonal = promoted in B)"""
    d = scored.dropna(subset=[f"{key_a}_rank", f"{key_b}_rank"])
    fig = go.Figure(go.Scattergl(x=d[f"{key_a}_rank"], y=d[f"{key_b}_rank"], mode="markers", text=d["cve_id"],
                                 marker=dict(color=ACCENTS["cyan"], size=6, opacity=0.6), name="CVEs"))
    mx = float(max(d[f"{key_a}_rank"].max(), d[f"{key_b}_rank"].max())) if len(d) else 1
    fig.add_trace(go.Scatter(x=[1, mx], y=[1, mx], mode="lines", line=dict(dash="dot", color="#9CA3AF"), name="no change"))
    return _base(fig, title or f"Rank: {key_a} vs {key_b} (1 = highest risk)", f"rank ({key_a})", f"rank ({key_b})")


def sensitivity_chart(sens: pd.DataFrame, metric: str = "spearman_vs_base",
                      title: str = "Weight sensitivity: agreement with base weights") -> go.Figure:
    """Which weight combinations preserve the base ranking? (each point = one weight vector)"""
    fig = go.Figure(go.Scatter(x=sens["w_cvss"], y=sens["w_kev"], mode="markers", text=sens["w_epss"].round(2).astype(str),
                               marker=dict(color=sens[metric], colorscale="Viridis", size=13, showscale=True,
                                           colorbar=dict(title=metric)),
                               hovertemplate="w_cvss=%{x}<br>w_kev=%{y}<br>w_epss=%{text}<br>" + metric + "=%{marker.color:.3f}<extra></extra>"))
    return _base(fig, title, "weight on CVSS", "weight on KEV (EPSS = 1 - CVSS - KEV)")


def cost_evolution(df: pd.DataFrame, title: str = "Reported average breach cost by report year") -> go.Figure:
    """How has the reported global average breach cost changed? (aggregate report statistic, USD millions)"""
    d = df.sort_values("year")
    return _base(go.Figure(go.Scatter(x=d["year"], y=d["value"], mode="lines+markers", line=dict(color=ACCENTS["orange"]))),
                 title, "Year", "USD millions (average)")


def industry_comparison(df: pd.DataFrame, title: str = "Reported average breach cost by industry") -> go.Figure:
    """Which industries report higher average breach costs? (aggregate; not linked to individual CVEs)"""
    d = df.sort_values("value")
    return _base(go.Figure(go.Bar(x=d["value"], y=d["industry"], orientation="h", marker_color=ACCENTS["violet"])),
                 title, "USD millions (average)", "Industry")
