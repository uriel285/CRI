"""Shared helpers for the analysis notebooks: data-mode resolution, safe loading, banners.

Modes (``config.yaml -> notebooks.data_mode`` or env ``CRI_DATA_MODE``):
  * ``samples`` - small REAL samples used to validate code. Outputs are NOT research findings.
  * ``full``    - complete datasets. Results may be reported (after review).

Guard rails:
  * Sample-mode outputs go to a separate, git-ignored directory and are never mixed with real ones.
  * Missing complete data raises ``MissingDataError`` with the exact commands to obtain it.
  * Synthetic ``CVE-2099-*`` data exists only as an explicit code-validation fallback in samples mode
    (when independent samples share no CVEs) and is never used in full mode.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

import numpy as np
import pandas as pd

from src.common import PROJECT_ROOT, load_config, resolve_path

VALID_MODES = ("samples", "full")
RAW_FALLBACK = {"nvd": ("raw_nvd", "nvd_*.json"), "kev": ("raw_kev", "kev_????????T??????Z.json"),
                "epss": ("raw_epss", "epss_*.csv.gz")}
SOURCE_COMMANDS = {"nvd": "python -m src.ingestion.nvd", "kev": "python -m src.ingestion.kev",
                   "epss": "python -m src.ingestion.epss"}


class MissingDataError(FileNotFoundError):
    """Raised when required data files are not available; the message explains how to obtain them."""


@dataclass(frozen=True)
class DataContext:
    """Resolved data locations and mode for one notebook session."""
    mode: str
    cfg: dict[str, Any]
    root: Path
    out_dir: Path
    files: dict[str, Optional[Path]] = field(default_factory=dict)
    verizon_dir: Optional[Path] = None
    verizon_pattern: str = "verizon_*.csv"
    synthetic_in_use: bool = False

    @property
    def is_sample(self) -> bool:
        return self.mode == "samples"

    @property
    def tag(self) -> str:
        """Short label appended to chart titles so test/sample output cannot pass as findings."""
        if self.synthetic_in_use:
            return "[SYNTHETIC CODE-VALIDATION DATA]"
        return "[SAMPLE - code validation only]" if self.is_sample else ""

    def title(self, text: str) -> str:
        return f"{text} {self.tag}".strip()

    @property
    def min_group_size(self) -> int:
        return int(self.cfg["notebooks"].get("min_group_size", 10))


# ------------------------------------------------------------------ resolution
def current_mode(cfg: Optional[Mapping[str, Any]] = None) -> str:
    """Mode from env ``CRI_DATA_MODE`` (priority) or ``config.yaml``."""
    cfg = cfg or load_config()
    mode = (os.environ.get("CRI_DATA_MODE") or cfg["notebooks"]["data_mode"]).strip().lower()
    if mode not in VALID_MODES:
        raise ValueError(f"data mode must be one of {VALID_MODES}, got {mode!r}")
    return mode


def _first_match(root: Path, patterns: Sequence[str], exclude_samples: bool) -> Optional[Path]:
    for pattern in patterns:
        hits = sorted(h for h in root.glob(pattern) if h.is_file() and not (exclude_samples and ".sample" in h.name))
        if hits:
            return hits[-1]
    return None


def _missing_message(ctx_mode: str, root: Path, cfg: Mapping[str, Any], missing: Sequence[str]) -> str:
    spec = cfg["notebooks"][ctx_mode]
    lines = [f"Required data files are missing for mode '{ctx_mode}' (looked under {root}):"]
    for key in missing:
        lines.append(f"  - {key}: patterns {spec.get(key)}")
    if ctx_mode == "full":
        cmds = [SOURCE_COMMANDS[k] for k in missing if k in SOURCE_COMMANDS]
        lines += ["", "To obtain the COMPLETE datasets (needs outbound access to NVD, CISA and FIRST):"]
        lines += [f"    {c}" for c in cmds] or ["    (business tables must be supplied manually)"]
        lines += ["    # or copy the complete files into: " + str(root),
                  "Then re-run this notebook. To validate code on the small samples instead:",
                  "    CRI_DATA_MODE=samples jupyter lab    (or set notebooks.data_mode in config.yaml)"]
    else:
        lines += ["", "Place the sample files under " + str(root) + " or switch to full data with CRI_DATA_MODE=full."]
    return "\n".join(lines)


def resolve_context(required: Sequence[str] = ("nvd", "kev", "epss"), cfg: Optional[dict[str, Any]] = None,
                    mode: Optional[str] = None) -> DataContext:
    """Locate data files for the active mode; raise ``MissingDataError`` if any required one is absent."""
    cfg = cfg or load_config()
    mode = (mode or current_mode(cfg)).lower()
    if mode not in VALID_MODES:
        raise ValueError(f"data mode must be one of {VALID_MODES}, got {mode!r}")
    spec = cfg["notebooks"][mode]
    root = resolve_path(spec["root"])
    files: dict[str, Optional[Path]] = {}
    for key in ("nvd", "kev", "epss", "ibm_statistics", "ibm_validation", "verizon_validation"):
        found = _first_match(root, spec.get(key, []), exclude_samples=(mode == "full")) if root.exists() else None
        if found is None and mode == "full" and spec.get("use_raw_dirs_fallback") and key in RAW_FALLBACK:
            path_key, pattern = RAW_FALLBACK[key]
            raw_dir = resolve_path(cfg["paths"][path_key])
            hits = sorted(raw_dir.glob(pattern)) if raw_dir.exists() else []
            found = hits[-1] if hits else None
        files[key] = found
    vdir = (root / spec["verizon_dir"]).resolve() if root.exists() else None
    has_verizon = bool(vdir and any(f for f in vdir.glob(spec["verizon_pattern"]) if "validation" not in f.name))
    missing = [k for k in required if (files.get(k) is None if k != "verizon" else not has_verizon)]
    if missing:
        raise MissingDataError(_missing_message(mode, root, cfg, missing))
    out_dir = resolve_path(cfg["notebooks"]["out_dirs"][mode])
    out_dir.mkdir(parents=True, exist_ok=True)
    return DataContext(mode=mode, cfg=cfg, root=root, out_dir=out_dir, files=files,
                       verizon_dir=vdir if has_verizon else None, verizon_pattern=spec["verizon_pattern"])


# ------------------------------------------------------------------ presentation
def show_banner(ctx: DataContext) -> None:
    """Display a prominent mode banner (HTML in Jupyter, plain text otherwise)."""
    if ctx.synthetic_in_use:
        msg, color = ("SYNTHETIC CODE-VALIDATION DATA (CVE-2099-*) IN USE. Values are random and exist only to "
                      "exercise the code. They say NOTHING about real vulnerabilities."), "#b91c1c"
    elif ctx.is_sample:
        msg, color = ("SAMPLE MODE: small real samples for validating code. Outputs are NOT research findings "
                      "(samples are partial, independent and may not overlap)."), "#b45309"
    else:
        msg, color = "FULL MODE: complete datasets. Review results and limitations before reporting.", "#166534"
    try:
        from IPython.display import HTML, display
        display(HTML(f'<div style="padding:10px 14px;border-left:6px solid {color};background:{color}22;'
                     f'font-weight:600">{msg}<br><span style="font-weight:400">out_dir: {ctx.out_dir}</span></div>'))
    except ImportError:
        print(f"*** {msg} ***")


def finding(ctx: DataContext, text: str) -> None:
    """Print a data-driven statement, prefixed so sample/synthetic output is never read as a finding."""
    prefix = ("[NOT A FINDING - synthetic code-validation data] " if ctx.synthetic_in_use
              else "[NOT A FINDING - sample run] " if ctx.is_sample else "[Observation] ")
    print(prefix + text)


def apply_plot_style() -> None:
    """Consistent dark-navy look for Plotly, Matplotlib and Seaborn."""
    import matplotlib as mpl
    import plotly.io as pio
    import seaborn as sns
    from src.visualization.charts import register_plotly_template
    register_plotly_template()
    pio.templates.default = "cri_dark"
    mpl.rcParams.update({"figure.facecolor": "#0B1026", "axes.facecolor": "#141B3A", "savefig.facecolor": "#0B1026",
                         "text.color": "#E6EAF5", "axes.labelcolor": "#E6EAF5", "xtick.color": "#E6EAF5",
                         "ytick.color": "#E6EAF5", "axes.edgecolor": "#3B4470", "grid.color": "#2A3358",
                         "axes.titleweight": "bold", "figure.dpi": 110})
    sns.set_theme(style="darkgrid", rc=dict(mpl.rcParams))


# ------------------------------------------------------------------ analysis dataset
def load_analysis_dataset(ctx: DataContext) -> pd.DataFrame:
    """Load ``vulnerabilities.parquet`` built by notebook 02 / ``src.processing.integration``."""
    path = ctx.out_dir / "vulnerabilities.parquet"
    if not path.exists():
        if ctx.is_sample:
            hint = "run notebook 02_data_cleaning.ipynb (samples mode)."
        else:
            hint = ("obtain the complete raw data (`python -m src.ingestion.nvd`, `python -m src.ingestion.kev`, "
                    "`python -m src.ingestion.epss`, or copy the files into "
                    f"{ctx.root}), then run notebook 02_data_cleaning.ipynb or `python -m src.processing.integration`.")
        raise MissingDataError(f"{path} not found. Build the analytical dataset first: {hint}")
    return pd.read_parquet(path)


def signal_overlap_summary(df: pd.DataFrame) -> dict[str, int]:
    """Counts that determine whether KEV/EPSS comparisons are feasible."""
    return {"n": len(df), "with_cvss": int(df["cvss"].notna().sum()), "with_epss": int(df["epss"].notna().sum()),
            "kev_true": int((df["is_kev"] == True).sum()), "kev_false": int((df["is_kev"] == False).sum()),  # noqa: E712
            "kev_unknown": int(df["is_kev"].isna().sum())}


def synthetic_validation_dataset(n: int = 600, seed: int = 42) -> pd.DataFrame:
    """EXPLICITLY SYNTHETIC dataset (CVE-2099-*) used only to exercise code in samples mode.

    The EPSS-KEV relationship is assumed BY CONSTRUCTION (KEV probability grows with EPSS); it says
    nothing about reality. ``dataset_origin`` marks every row.
    """
    rng = np.random.default_rng(seed)
    cvss = np.round(np.clip(rng.normal(6.5, 1.8, n), 0.1, 10), 1)
    epss = np.clip(rng.beta(0.4, 8, n), 0, 1)
    p_kev = 0.01 + 0.9 * epss
    kev = rng.random(n) < p_kev
    cvss = np.where(rng.random(n) < 0.08, np.nan, cvss)
    epss = np.where(rng.random(n) < 0.05, np.nan, epss)
    published = pd.Timestamp("2099-01-01", tz="UTC") + pd.to_timedelta(rng.integers(0, 90, n), unit="D")
    cwe_pool = np.array(["CWE-79", "CWE-89", "CWE-20", "CWE-787", "CWE-22", "CWE-352", "NVD-CWE-Other"])
    return pd.DataFrame({
        "cve_id": [f"CVE-2099-{i:05d}" for i in range(n)], "published": published,
        "cvss": cvss, "cvss_version": pd.Series(np.where(np.isnan(cvss), None, "3.1"), dtype="string"),
        "epss": epss, "epss_percentile": pd.Series(epss).rank(pct=True).to_numpy(),
        "is_kev": pd.array(kev, dtype="boolean"), "cwe": rng.choice(cwe_pool, n),
        "attack_vector": rng.choice(["NETWORK", "LOCAL", "ADJACENT_NETWORK", "PHYSICAL"], n, p=[.6, .25, .1, .05]),
        "vuln_status": rng.choice(["Analyzed", "Awaiting Analysis", "Deferred"], n, p=[.5, .3, .2]),
        "cvss_source_type": rng.choice(["Primary", "Secondary"], n, p=[.2, .8]),
        "dataset_origin": "SYNTHETIC_CODE_VALIDATION"})


def ensure_cross_source_signal(ctx: DataContext, df: pd.DataFrame) -> tuple[DataContext, pd.DataFrame]:
    """Return ``(ctx, df)`` guaranteeing enough EPSS/KEV overlap to exercise comparison code.

    * FULL mode: never substitutes data; a printed warning is emitted if signals are too sparse.
    * SAMPLES mode: if independent samples share too few CVEs, switch to the explicit synthetic
      code-validation dataset (loudly flagged; written only under the sample out_dir).
    """
    s = signal_overlap_summary(df)
    need = int(ctx.cfg["notebooks"].get("min_samples_for_synthetic_fallback", 30))
    sparse = s["with_epss"] < need or min(s["kev_true"], s["kev_false"]) < max(5, need // 6)
    if not sparse:
        return ctx, df
    if not ctx.is_sample:
        print(f"WARNING: sparse cross-source signal in FULL data ({s}). Statistical tests may be skipped.")
        return ctx, df
    synth = synthetic_validation_dataset()
    synth.to_parquet(ctx.out_dir / "vulnerabilities_SYNTHETIC_validation.parquet", index=False)
    new_ctx = DataContext(**{**ctx.__dict__, "synthetic_in_use": True})
    print(f"Real samples share too few CVEs across sources ({s}). Using the explicit SYNTHETIC "
          f"code-validation dataset ({len(synth)} rows, CVE-2099-*) for this section. NOT FINDINGS.")
    return new_ctx, synth
