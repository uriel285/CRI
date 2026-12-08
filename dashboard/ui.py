"""Shared UI helpers for the Streamlit dashboard.

This module only handles presentation and data loading. All scoring, comparison and sensitivity logic lives in
``src/risk`` and all chart construction in ``src/visualization`` - the dashboard never reimplements it.
"""
from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.common import load_config                                           # noqa: E402
from src.notebook_support import (MissingDataError, current_mode, resolve_context,   # noqa: E402
                                  synthetic_validation_dataset)
from src.risk.scoring import calculate_risk_score, load_scoring_settings            # noqa: E402
from src.visualization import charts                                                # noqa: E402

CSS = """
<style>
.stApp {background:#0B1026;}
[data-testid="stMetric"] {background:#141B3A;border:1px solid #2A3358;border-left:4px solid #22D3EE;
  padding:12px 16px;border-radius:10px;}
[data-testid="stMetricLabel"] p {color:#9CA3AF;font-size:0.82rem;}
h1,h2,h3 {letter-spacing:-0.01em;}
.cri-banner {padding:10px 14px;border-radius:8px;margin-bottom:12px;font-weight:600;}
.cri-sample {background:#b4530922;border-left:6px solid #b45309;}
.cri-synth {background:#b91c1c22;border-left:6px solid #b91c1c;}
.cri-full {background:#16653422;border-left:6px solid #166534;}
.cri-caption {color:#9CA3AF;font-size:0.8rem;margin:6px 0 12px 0;}
.cri-exp {background:#8B5CF622;border-left:6px solid #8B5CF6;padding:8px 12px;border-radius:6px;font-size:0.9rem;}
</style>
"""


@dataclass
class Bundle:
    """Everything a page needs; ``mode`` is 'samples' | 'full' and ``synthetic`` marks the code-validation dataset."""
    cfg: dict[str, Any]
    mode: str
    synthetic: bool
    df: pd.DataFrame
    ibm: Optional[pd.DataFrame]
    vz: Optional[pd.DataFrame]
    meta: dict[str, Any] = field(default_factory=dict)
    out_dir: Optional[Path] = None

    @property
    def tag(self) -> str:
        if self.synthetic:
            return "[SYNTHETIC CODE-VALIDATION]"
        return "[SAMPLE]" if self.mode == "samples" else ""

    def title(self, text: str) -> str:
        return f"{text} {self.tag}".strip()


def get_cfg() -> dict[str, Any]:
    """Configuration accessor (isolated so tests can substitute paths)."""
    return load_config()


@st.cache_data(show_spinner="Loading data...")
def _load(out_dir: str, stamp: float, synthetic: bool) -> dict[str, Any]:
    out = Path(out_dir)
    if synthetic:
        return {"df": synthetic_validation_dataset(), "ibm": None, "vz": None,
                "meta": {"data_origin": "synthetic"}}
    path = out / "vulnerabilities.parquet"
    read = lambda n: pd.read_parquet(out / n) if (out / n).exists() else None      # noqa: E731
    meta_path = out / "dataset_metadata.json"
    return {"df": pd.read_parquet(path), "ibm": read("ibm_statistics.parquet"), "vz": read("verizon_statistics.parquet"),
            "meta": json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}}


def init(page_title: str, icon: str = "🛡️") -> Bundle:
    """Page bootstrap: config, theme, sidebar mode controls, data loading and the mode banner."""
    st.set_page_config(page_title=f"{page_title} | Cyber Risk Intelligence", page_icon=icon, layout="wide")
    st.markdown(CSS, unsafe_allow_html=True)
    cfg = get_cfg()
    mode = current_mode(cfg)
    synthetic = False
    with st.sidebar:
        st.markdown("### 🛡️ Cyber Risk Intelligence")
        st.caption(f"Data mode: **{mode}**")
        if mode == "samples":
            synthetic = st.checkbox("Use synthetic code-validation data (CVE-2099-*)", key="use_synthetic",
                                    help="Random data to exercise the dashboard when independent samples share no CVEs. "
                                         "It says nothing about real vulnerabilities.")
    try:
        ctx = resolve_context(required=(), cfg=cfg, mode=mode)
        path = ctx.out_dir / "vulnerabilities.parquet"
        if not synthetic and not path.exists():
            hint = ("Run notebook `02_data_cleaning.ipynb` (samples mode)." if mode == "samples" else
                    "Obtain the complete data (`python -m src.ingestion.nvd`, `python -m src.ingestion.kev`, "
                    "`python -m src.ingestion.epss`) and run `python -m src.processing.integration`.")
            raise MissingDataError(f"{path} not found. {hint}")
        data = _load(str(ctx.out_dir), path.stat().st_mtime if path.exists() else 0.0, synthetic)
    except MissingDataError as exc:
        st.error(f"Dataset not available.\n\n{exc}")
        st.stop()
    bundle = Bundle(cfg=cfg, mode=mode, synthetic=synthetic, df=data["df"].copy(), ibm=data["ibm"], vz=data["vz"],
                    meta=data["meta"], out_dir=ctx.out_dir)
    banner(bundle)
    return bundle


def banner(b: Bundle) -> None:
    if b.synthetic:
        st.markdown('<div class="cri-banner cri-synth">SYNTHETIC CODE-VALIDATION DATA (CVE-2099-*). Values are random and '
                    'describe nothing real.</div>', unsafe_allow_html=True)
    elif b.mode == "samples":
        st.markdown('<div class="cri-banner cri-sample">SAMPLE MODE: small partial real samples used to validate the '
                    'dashboard. Nothing shown is a research finding.</div>', unsafe_allow_html=True)
    else:
        st.markdown('<div class="cri-banner cri-full">FULL MODE: complete datasets.</div>', unsafe_allow_html=True)


def experimental_note() -> None:
    st.markdown('<div class="cri-exp"><b>Experimental score.</b> The Cyber Risk Score is an exploratory prioritization aid with '
                'initial, non-optimized weights. It is <b>not</b> a validated risk measurement or a remediation SLA.</div>',
                unsafe_allow_html=True)


def caption(text: str) -> None:
    st.markdown(f'<div class="cri-caption">{text}</div>', unsafe_allow_html=True)


def sources_caption(b: Bundle) -> str:
    """One-line provenance: window, KEV catalog and EPSS snapshot dates (from dataset metadata)."""
    if b.synthetic:
        return "Source: synthetic generator (code validation only)."
    src = b.meta.get("sources", {}) if b.meta else {}
    kev, epss = src.get("kev") or {}, src.get("epss") or {}
    pub = b.df["published"]
    parts = [f"NVD CVEs published {pub.min():%Y-%m-%d} to {pub.max():%Y-%m-%d} (UTC)"]
    parts.append(f"CISA KEV catalogVersion {kev.get('catalogVersion', 'n/a')}" + (" (partial sample)" if kev.get("is_partial_sample") else ""))
    parts.append(f"FIRST EPSS snapshot {epss.get('snapshot_score_date', 'n/a')}")
    return "Sources: " + " | ".join(parts)


def kev_status_label(df: pd.DataFrame) -> pd.Series:
    return charts.kev_label(df["is_kev"])


@st.cache_data(show_spinner=False)
def score(df: pd.DataFrame, weights: tuple, thresholds: tuple) -> pd.DataFrame:
    """Thin cached wrapper over ``src.risk.scoring.calculate_risk_score`` (no logic here)."""
    return calculate_risk_score(df, dict(weights), dict(thresholds))


def weight_controls(settings) -> tuple[str, dict[str, float]]:
    """Sidebar controls returning a label and weights summing to 1. Custom values are normalised for display only."""
    presets = {"Model C - full (CVSS 30 / EPSS 30 / KEV 40)": settings.weights,
               "Model A - CVSS only": settings.scenarios["model_a_cvss_only"],
               "Model B - CVSS 50 / EPSS 50": settings.scenarios["model_b_cvss_epss"]}
    with st.sidebar:
        st.markdown("#### Scoring weights")
        choice = st.radio("Scenario", [*presets, "Custom"], key="weight_choice")
        if choice != "Custom":
            return choice, dict(presets[choice])
        raw = {k: st.slider(f"{k.upper()} weight", 0, 100, int(v * 100), key=f"w_{k}")
               for k, v in settings.weights.items()}
        total = sum(raw.values())
        if total == 0:
            st.error("At least one weight must be greater than 0.")
            st.stop()
        norm = {k: v / total for k, v in raw.items()}
        st.caption("Normalised: " + ", ".join(f"{k.upper()} {v:.0%}" for k, v in norm.items()))
        return "Custom", norm
