"""Configurable, explainable Cyber Risk Score (CRS).

EXPERIMENTAL: weights and category thresholds are initial assumptions, not empirically optimal and
not validated risk measurements. See docs/methodology.md.

    CRS = sum(w_i * x_i for available i) / sum(w_i for available i)

with x_cvss = CVSS*10, x_epss = EPSS*100, x_kev = 100 if is_kev else 0 (all in [0, 100]).

Design rules
- A missing component is excluded and the remaining weights are renormalized (missing != zero risk).
- Missing KEV status (<NA>) is NOT False; it is treated as an unavailable component.
- Invalid values (out of range, non-numeric, non-finite, non-boolean KEV) raise ``ScoringError``
  by default instead of passing silently (``invalid="coerce"`` turns them into missing, explicitly).
- ``data_completeness`` is the share of the 3 components available in the *data*, independent of the
  scenario weights. A row is "Unclassified" when no component with positive weight is available.
- Scores are rounded to 10 decimals only to remove floating-point noise at category boundaries.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Mapping, Optional

import numpy as np
import pandas as pd

COMPONENTS = ("cvss", "epss", "kev")
RISK_LEVELS = ["Unclassified", "Low", "Medium", "High", "Critical"]
DEFAULT_WEIGHTS = {"cvss": 0.30, "epss": 0.30, "kev": 0.40}
DEFAULT_THRESHOLDS = {"critical": 80.0, "high": 60.0, "medium": 40.0}
DEFAULT_SCENARIOS = {
    "model_a_cvss_only": {"cvss": 1.0, "epss": 0.0, "kev": 0.0},
    "model_b_cvss_epss": {"cvss": 0.5, "epss": 0.5, "kev": 0.0},
    "model_c_full": {"cvss": 0.3, "epss": 0.3, "kev": 0.4},
}
WEIGHT_TOLERANCE = 1e-9


class ScoringError(ValueError):
    """Raised for invalid scoring inputs or configuration."""


@dataclass(frozen=True)
class ScoringSettings:
    """Validated scoring configuration."""
    weights: dict[str, float]
    scenarios: dict[str, dict[str, float]]
    thresholds: dict[str, float]


# ------------------------------------------------------------------ configuration
def validate_weights(weights: Mapping[str, Any]) -> dict[str, float]:
    """Validate that weights cover exactly cvss/epss/kev, are finite, non-negative and sum to 1."""
    if not isinstance(weights, Mapping):
        raise ScoringError("weights must be a mapping with keys cvss, epss, kev")
    if set(weights) != set(COMPONENTS):
        raise ScoringError(f"weights must have exactly the keys {list(COMPONENTS)}; got {sorted(weights)}")
    out: dict[str, float] = {}
    for key in COMPONENTS:
        value = weights[key]
        if isinstance(value, bool) or not isinstance(value, (int, float, np.integer, np.floating)):
            raise ScoringError(f"weight '{key}' must be numeric, got {value!r}")
        value = float(value)
        if not math.isfinite(value) or value < 0:
            raise ScoringError(f"weight '{key}' must be finite and >= 0, got {value}")
        out[key] = value
    total = sum(out.values())
    if abs(total - 1.0) > WEIGHT_TOLERANCE:
        raise ScoringError(f"weights must sum to 1.0, got {total}")
    return out


def validate_thresholds(thresholds: Mapping[str, Any]) -> dict[str, float]:
    """Validate 0 < medium < high < critical <= 100."""
    if not isinstance(thresholds, Mapping) or set(thresholds) != {"critical", "high", "medium"}:
        raise ScoringError("thresholds must have exactly the keys critical, high, medium")
    try:
        t = {k: float(thresholds[k]) for k in ("critical", "high", "medium")}
    except (TypeError, ValueError) as exc:
        raise ScoringError(f"thresholds must be numeric: {exc}") from exc
    if not all(math.isfinite(v) for v in t.values()) or not (0 < t["medium"] < t["high"] < t["critical"] <= 100):
        raise ScoringError(f"thresholds must satisfy 0 < medium < high < critical <= 100, got {t}")
    return t


def load_scoring_settings(cfg: Optional[Mapping[str, Any]] = None) -> ScoringSettings:
    """Read and validate the ``scoring`` section of ``config.yaml``."""
    if cfg is None:
        from src.common import load_config
        cfg = load_config()
    try:
        s = cfg["scoring"]
        return ScoringSettings(
            weights=validate_weights(s["weights"]),
            scenarios={k: validate_weights(v) for k, v in s["scenarios"].items()},
            thresholds=validate_thresholds(s["thresholds"]))
    except KeyError as exc:
        raise ScoringError(f"config is missing scoring setting {exc}") from exc


# ------------------------------------------------------------------ normalization
def _check_invalid(bad: np.ndarray, series: pd.Series, name: str, rule: str, invalid: str) -> None:
    if bad.any() and invalid == "raise":
        first = int(np.flatnonzero(bad)[0])
        raise ScoringError(f"{name}: {int(bad.sum())} invalid value(s) ({rule}); "
                           f"first at position {first}: {series.iloc[first]!r}")
    if bad.any():
        import logging
        logging.getLogger(__name__).warning("%s: %d invalid value(s) set to missing (%s)",
                                            name, int(bad.sum()), rule)


def _bounded_numeric(series: pd.Series, low: float, high: float, name: str, invalid: str) -> np.ndarray:
    num = pd.to_numeric(series, errors="coerce").astype(float).to_numpy()
    present = series.notna().to_numpy()
    bad = present & (np.isnan(num) | ~((num >= low) & (num <= high)))   # NaN/inf/out-of-range
    _check_invalid(bad, series, name, f"must be numeric in [{low}, {high}]", invalid)
    return np.where(bad, np.nan, num)


def _kev_values(series: pd.Series, name: str, invalid: str) -> np.ndarray:
    """Return 1.0 / 0.0 / NaN (unknown). Missing is never converted to False."""
    if str(series.dtype) in ("boolean", "bool"):
        return series.to_numpy(dtype="float", na_value=np.nan)
    out = np.full(len(series), np.nan)
    bad = np.zeros(len(series), dtype=bool)
    for i, v in enumerate(series.to_numpy(dtype=object)):
        if v is None or v is pd.NA or (isinstance(v, float) and math.isnan(v)):
            continue
        if isinstance(v, (bool, np.bool_)):
            out[i] = float(v)
        elif isinstance(v, (int, float, np.integer, np.floating)) and v in (0, 1):
            out[i] = float(v)
        else:
            bad[i] = True
    _check_invalid(bad, series, name, "must be True/False/missing", invalid)
    return out


def normalize_components(df: pd.DataFrame, *, cvss_col: str = "cvss", epss_col: str = "epss",
                         kev_col: str = "is_kev", invalid: str = "raise") -> np.ndarray:
    """Return an (n, 3) array [cvss_norm, epss_norm, kev_norm] in [0, 100] with NaN = unavailable."""
    if invalid not in ("raise", "coerce"):
        raise ScoringError("invalid must be 'raise' or 'coerce'")
    missing = [c for c in (cvss_col, epss_col, kev_col) if c not in df.columns]
    if missing:
        raise ScoringError(f"input is missing required columns: {missing}")
    cvss = _bounded_numeric(df[cvss_col], 0, 10, cvss_col, invalid) * 10
    epss = _bounded_numeric(df[epss_col], 0, 1, epss_col, invalid) * 100
    kev = _kev_values(df[kev_col], kev_col, invalid) * 100
    return np.column_stack([cvss, epss, kev])


def score_matrix(norm: np.ndarray, weights: Mapping[str, float]) -> dict[str, np.ndarray]:
    """Core renormalized weighted score on an (n, 3) normalized matrix."""
    w = validate_weights(weights)
    wvec = np.array([w[c] for c in COMPONENTS])
    available = ~np.isnan(norm)
    eff = available * wvec
    denom = eff.sum(axis=1)
    usable = denom > 0
    safe = np.where(usable, denom, 1.0)
    eff_w = np.where(usable[:, None], eff / safe[:, None], np.nan)
    # Contribution is NaN (not 0.0) for unavailable components: absent != zero risk.
    contrib = np.where(available, np.where(available, norm, 0.0) * eff_w, np.nan)
    score = np.where(usable, np.nansum(contrib, axis=1), np.nan)
    score = np.round(np.clip(score, 0, 100), 10)
    return {"score": score, "effective_weights": eff_w, "contributions": contrib,
            "available": available}


def classify_scores(scores: pd.Series, thresholds: Optional[Mapping[str, float]] = None) -> pd.Series:
    """Map scores to ordered categories; NaN -> 'Unclassified'. Lower bounds are inclusive."""
    t = validate_thresholds(thresholds or DEFAULT_THRESHOLDS)
    s = pd.to_numeric(scores, errors="coerce").astype(float).to_numpy()
    labels = np.select([np.isnan(s), s >= t["critical"], s >= t["high"], s >= t["medium"]],
                       ["Unclassified", "Critical", "High", "Medium"], default="Low")
    return pd.Series(pd.Categorical(labels, categories=RISK_LEVELS, ordered=True), index=scores.index)


def calculate_risk_score(df: pd.DataFrame, weights: Optional[Mapping[str, float]] = None,
                         thresholds: Optional[Mapping[str, float]] = None, *, cvss_col: str = "cvss",
                         epss_col: str = "epss", kev_col: str = "is_kev",
                         invalid: str = "raise") -> pd.DataFrame:
    """Return a copy of ``df`` with normalized inputs, score, completeness, level and breakdown.

    Added columns: cvss_norm, epss_norm, kev_norm, cyber_risk_score, data_completeness, risk_level,
    effective_weight_{cvss,epss,kev}, contribution_{cvss,epss,kev}. The input is never modified.
    """
    w = validate_weights(weights or DEFAULT_WEIGHTS)
    validate_thresholds(thresholds or DEFAULT_THRESHOLDS)
    norm = normalize_components(df, cvss_col=cvss_col, epss_col=epss_col, kev_col=kev_col, invalid=invalid)
    res = score_matrix(norm, w)
    out = df.copy()
    for i, c in enumerate(COMPONENTS):
        out[f"{c}_norm"] = norm[:, i]
        out[f"effective_weight_{c}"] = res["effective_weights"][:, i]
        out[f"contribution_{c}"] = res["contributions"][:, i]
    out["cyber_risk_score"] = res["score"]
    out["data_completeness"] = res["available"].sum(axis=1) / len(COMPONENTS)
    out["risk_level"] = classify_scores(out["cyber_risk_score"], thresholds).array
    return out


# ------------------------------------------------------------------ explanation
def explain_score(row: Mapping[str, Any], weights: Optional[Mapping[str, float]] = None,
                  thresholds: Optional[Mapping[str, float]] = None) -> dict[str, Any]:
    """Explain one scored row (from ``calculate_risk_score``) component by component."""
    w = validate_weights(weights or DEFAULT_WEIGHTS)
    validate_thresholds(thresholds or DEFAULT_THRESHOLDS)
    raw = {"cvss": row.get("cvss"), "epss": row.get("epss"), "kev": row.get("is_kev")}
    comps, notes = [], []
    for c in COMPONENTS:
        norm, eff, contrib = row.get(f"{c}_norm"), row.get(f"effective_weight_{c}"), row.get(f"contribution_{c}")
        avail = norm is not None and not pd.isna(norm)
        comps.append({"component": c, "available": bool(avail),
                      "raw_value": None if pd.isna(raw[c]) else raw[c],
                      "normalized": float(norm) if avail else None, "nominal_weight": w[c],
                      "effective_weight": None if pd.isna(eff) else float(eff),
                      "contribution": None if pd.isna(contrib) else float(contrib)})
        if not avail:
            notes.append(f"{c.upper()} is unavailable and was excluded; its weight was redistributed "
                         f"(missing data is not treated as zero risk).")
    score = row.get("cyber_risk_score")
    scored = score is not None and not pd.isna(score)
    if scored:
        terms = " + ".join(f"{k['effective_weight']:.3f}×{k['normalized']:.1f}" for k in comps if k["available"])
        formula = f"CRS = {terms} = {float(score):.2f}"
    else:
        formula = "No usable score component: vulnerability left Unclassified."
    return {"cve_id": row.get("cve_id"), "score": float(score) if scored else None,
            "risk_level": str(row.get("risk_level")), "data_completeness": row.get("data_completeness"),
            "components": comps, "formula": formula, "notes": notes,
            "disclaimer": "Experimental prioritization aid; not a validated risk measurement."}
