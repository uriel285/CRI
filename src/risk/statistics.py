"""Statistical helpers for the exploratory analysis (non-parametric, assumption-light).

Effect sizes are descriptive; associations are never interpreted causally. Note that KEV and EPSS
are related signals (EPSS may reflect observed exploitation), so group differences between them
are partly expected by construction and are not independent evidence.
"""
from __future__ import annotations

import math
from typing import Callable, Optional

import numpy as np
import pandas as pd
from scipy import stats


def _clean(x) -> np.ndarray:
    arr = pd.to_numeric(pd.Series(x), errors="coerce").to_numpy(dtype=float)
    return arr[~np.isnan(arr)]


def cliffs_delta_magnitude(delta: float) -> str:
    """Romano et al. (2006) thresholds: <0.147 negligible, <0.33 small, <0.474 medium, else large."""
    d = abs(delta)
    return "negligible" if d < 0.147 else "small" if d < 0.33 else "medium" if d < 0.474 else "large"


def group_sizes_ok(a, b, min_size: int = 10) -> bool:
    """True if both groups have at least ``min_size`` non-missing observations."""
    return len(_clean(a)) >= min_size and len(_clean(b)) >= min_size


def mann_whitney(a, b, alternative: str = "two-sided") -> dict[str, float]:
    """Mann-Whitney U for group ``a`` vs ``b`` with probability of superiority and Cliff's delta.

    ``prob_superiority`` = P(a > b) + 0.5 P(a = b) = U/(n_a n_b); ``cliffs_delta`` = 2*that - 1
    (= rank-biserial correlation), in [-1, 1]; positive means ``a`` tends to be larger.
    """
    x, y = _clean(a), _clean(b)
    if len(x) < 1 or len(y) < 1:
        raise ValueError("both groups need at least one non-missing observation")
    res = stats.mannwhitneyu(x, y, alternative=alternative)
    prob = float(res.statistic) / (len(x) * len(y))
    delta = 2 * prob - 1
    return {"n_a": len(x), "n_b": len(y), "median_a": float(np.median(x)), "median_b": float(np.median(y)),
            "U": float(res.statistic), "p_value": float(res.pvalue), "prob_superiority": prob,
            "cliffs_delta": delta, "magnitude": cliffs_delta_magnitude(delta)}


def bootstrap_ci(a, b, statistic: Callable[[np.ndarray, np.ndarray], float], n_boot: int = 2000,
                 seed: int = 42, alpha: float = 0.05) -> tuple[float, float, float]:
    """Percentile bootstrap CI for ``statistic(a, b)``; each group is resampled independently."""
    x, y = _clean(a), _clean(b)
    if len(x) < 2 or len(y) < 2:
        raise ValueError("bootstrap needs at least 2 observations per group")
    rng = np.random.default_rng(seed)
    est = float(statistic(x, y))
    boots = np.array([statistic(rng.choice(x, len(x)), rng.choice(y, len(y))) for _ in range(n_boot)])
    lo, hi = np.percentile(boots, [100 * alpha / 2, 100 * (1 - alpha / 2)])
    return est, float(lo), float(hi)


def median_difference_ci(a, b, n_boot: int = 2000, seed: int = 42, alpha: float = 0.05):
    """Bootstrap CI for median(a) - median(b)."""
    return bootstrap_ci(a, b, lambda u, v: np.median(u) - np.median(v), n_boot, seed, alpha)


def spearman_ci(x, y, alpha: float = 0.05) -> dict[str, float]:
    """Spearman rho with p-value and an approximate Fisher-z CI (Bonett-Wright SE = sqrt((1+rho^2/2)/(n-3)))."""
    df = pd.concat([pd.to_numeric(pd.Series(x), errors="coerce"),
                    pd.to_numeric(pd.Series(y), errors="coerce")], axis=1).dropna()
    n = len(df)
    out = {"n": n, "rho": np.nan, "p_value": np.nan, "ci_low": np.nan, "ci_high": np.nan}
    if n < 4 or df.iloc[:, 0].nunique() < 2 or df.iloc[:, 1].nunique() < 2:
        return out
    res = stats.spearmanr(df.iloc[:, 0], df.iloc[:, 1])
    rho = float(res.statistic)
    out.update(rho=rho, p_value=float(res.pvalue))
    if abs(rho) < 1:
        z, se = math.atanh(rho), math.sqrt((1 + rho**2 / 2) / (n - 3))
        crit = stats.norm.ppf(1 - alpha / 2)
        out.update(ci_low=math.tanh(z - crit * se), ci_high=math.tanh(z + crit * se))
    return out


def wilson_interval(k: int, n: int, alpha: float = 0.05) -> tuple[float, float, float]:
    """Wilson score interval for a proportion k/n -> (p, low, high)."""
    if n <= 0 or not 0 <= k <= n:
        raise ValueError("require n > 0 and 0 <= k <= n")
    z, p = stats.norm.ppf(1 - alpha / 2), k / n
    denom = 1 + z**2 / n
    centre = (p + z**2 / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z**2 / (4 * n**2)) / denom
    return p, max(0.0, round(centre - half, 12)), min(1.0, round(centre + half, 12))   # rounding removes float noise at 0/1
