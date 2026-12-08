"""Scenario comparison, ranking analysis and weight-sensitivity for the Cyber Risk Score.

Ranks: 1 = highest risk; ties share the minimum rank ("min" method); unscored rows have NaN rank.
Top-N selection breaks score ties by ``cve_id`` so results are deterministic.

CAUTION: KEV and EPSS overlap (EPSS is a model that may reflect observed exploitation), so scenario
differences are not independent evidence and weights are policy assumptions, not optimized values.
"""
from __future__ import annotations

import warnings
from typing import Mapping, Optional, Sequence

import numpy as np
import pandas as pd
from scipy import stats

from src.risk.scoring import (COMPONENTS, DEFAULT_SCENARIOS, DEFAULT_THRESHOLDS, DEFAULT_WEIGHTS,
                              RISK_LEVELS, ScoringError, calculate_risk_score, classify_scores,
                              normalize_components, score_matrix, validate_weights)


# ------------------------------------------------------------------ scenario scoring
def rank_scores(scores: pd.Series) -> pd.Series:
    """Descending rank (1 = highest); ties share the minimum rank; NaN stays NaN."""
    return pd.to_numeric(scores, errors="coerce").rank(method="min", ascending=False)


def score_scenarios(df: pd.DataFrame, scenarios: Optional[Mapping[str, Mapping[str, float]]] = None,
                    thresholds: Optional[Mapping[str, float]] = None, **column_kwargs) -> pd.DataFrame:
    """Score ``df`` under each scenario, adding ``<key>_score``, ``<key>_level`` and ``<key>_rank``."""
    scenarios = scenarios or DEFAULT_SCENARIOS
    out = df.copy()
    last = None
    for key, weights in scenarios.items():
        last = calculate_risk_score(df, weights, thresholds, **column_kwargs)
        out[f"{key}_score"] = last["cyber_risk_score"].to_numpy()
        out[f"{key}_level"] = last["risk_level"].array
        out[f"{key}_rank"] = rank_scores(out[f"{key}_score"])
    if last is not None:
        out["data_completeness"] = last["data_completeness"].to_numpy()
    return out


# ------------------------------------------------------------------ rank comparison
def compare_rankings(scored: pd.DataFrame, key_a: str, key_b: str) -> dict[str, float]:
    """Spearman and Kendall (tau-b) between two scenarios over CVEs scored by both."""
    a, b = scored[f"{key_a}_score"], scored[f"{key_b}_score"]
    both = a.notna() & b.notna()
    result = {"n_common": int(both.sum()), "n_only_a": int((a.notna() & b.isna()).sum()),
              "n_only_b": int((b.notna() & a.isna()).sum()), "spearman": np.nan, "kendall_tau_b": np.nan}
    if both.sum() >= 3 and a[both].nunique() > 1 and b[both].nunique() > 1:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            result["spearman"] = float(stats.spearmanr(a[both], b[both]).statistic)
            result["kendall_tau_b"] = float(stats.kendalltau(a[both], b[both]).statistic)
    return result


def rank_correlation_matrix(scored: pd.DataFrame, keys: Sequence[str], method: str = "spearman") -> pd.DataFrame:
    """Pairwise rank-correlation matrix among scenarios (``spearman`` or ``kendall_tau_b``)."""
    if method not in ("spearman", "kendall_tau_b"):
        raise ValueError("method must be 'spearman' or 'kendall_tau_b'")
    mat = pd.DataFrame(index=list(keys), columns=list(keys), dtype=float)
    for a in keys:
        for b in keys:
            mat.loc[a, b] = 1.0 if a == b else compare_rankings(scored, a, b)[method]
    return mat


# ------------------------------------------------------------------ category changes
def category_transitions(scored: pd.DataFrame, from_key: str, to_key: str) -> pd.DataFrame:
    """Contingency table of risk levels: rows = ``from_key`` level, columns = ``to_key`` level."""
    f = pd.Categorical(scored[f"{from_key}_level"], categories=RISK_LEVELS, ordered=True)
    t = pd.Categorical(scored[f"{to_key}_level"], categories=RISK_LEVELS, ordered=True)
    table = pd.crosstab(pd.Series(f, name=f"from: {from_key}"), pd.Series(t, name=f"to: {to_key}"), dropna=False)
    return table.reindex(index=RISK_LEVELS, columns=RISK_LEVELS, fill_value=0)


def level_movements(scored: pd.DataFrame, from_key: str, to_key: str, id_col: str = "cve_id") -> pd.DataFrame:
    """Per-CVE movement between two scenarios.

    ``movement`` is Promoted / Demoted / Unchanged among CVEs classified in both, plus
    "Newly classified" / "Lost classification" when a CVE gains or loses a usable score.
    ``rank_change`` > 0 means the CVE moved UP in priority (smaller rank number).
    """
    lf = pd.Categorical(scored[f"{from_key}_level"], categories=RISK_LEVELS, ordered=True).codes
    lt = pd.Categorical(scored[f"{to_key}_level"], categories=RISK_LEVELS, ordered=True).codes
    both = (lf > 0) & (lt > 0)
    movement = np.select(
        [both & (lt > lf), both & (lt < lf), (lf == 0) & (lt > 0), (lf > 0) & (lt == 0), (lf == 0) & (lt == 0)],
        ["Promoted", "Demoted", "Newly classified", "Lost classification", "Unclassified in both"],
        default="Unchanged")
    out = pd.DataFrame({
        id_col: scored[id_col].to_numpy(),
        "level_from": scored[f"{from_key}_level"].astype(str).to_numpy(),
        "level_to": scored[f"{to_key}_level"].astype(str).to_numpy(),
        "level_steps": np.where(both, lt - lf, np.nan),
        "rank_from": scored[f"{from_key}_rank"].to_numpy(),
        "rank_to": scored[f"{to_key}_rank"].to_numpy(),
        "movement": movement})
    out["rank_change"] = out["rank_from"] - out["rank_to"]
    return out


def movement_summary(movements: pd.DataFrame) -> pd.Series:
    """Counts per movement type."""
    return movements["movement"].value_counts()


# ------------------------------------------------------------------ top-N and distributions
def top_n_table(scored: pd.DataFrame, key: str, n: int = 20, columns: Optional[Sequence[str]] = None,
                id_col: str = "cve_id") -> pd.DataFrame:
    """Top-N CVEs for a scenario (score desc, then id asc). Unscored rows are excluded."""
    col = f"{key}_score"
    ranked = scored.dropna(subset=[col]).sort_values([col, id_col], ascending=[False, True], kind="stable")
    ranked = ranked.head(n)
    return ranked[list(columns)] if columns else ranked


def top_n_overlap(scored: pd.DataFrame, keys: Sequence[str], n: int = 50, id_col: str = "cve_id") -> pd.DataFrame:
    """Matrix of how many CVEs two scenarios share in their top-N lists."""
    sets = {k: set(top_n_table(scored, k, n, id_col=id_col)[id_col]) for k in keys}
    return pd.DataFrame({b: {a: len(sets[a] & sets[b]) for a in keys} for b in keys})


def score_distribution_summary(scored: pd.DataFrame, keys: Sequence[str]) -> pd.DataFrame:
    """Descriptive statistics of each scenario's scores plus scored/unclassified counts."""
    rows = {}
    for k in keys:
        s = scored[f"{k}_score"]
        d = s.describe(percentiles=[0.25, 0.5, 0.75, 0.9])
        d["n_unclassified"] = int(s.isna().sum())
        rows[k] = d
    return pd.DataFrame(rows).T


# ------------------------------------------------------------------ overlap of signals
def signal_correlations(df: pd.DataFrame, cvss_col: str = "cvss", epss_col: str = "epss",
                        kev_col: str = "is_kev") -> pd.DataFrame:
    """Pairwise Spearman correlations among CVSS, EPSS and KEV (pairwise-complete observations).

    Descriptive only: association does not imply causation, and KEV/EPSS are related signals.
    """
    kev = pd.Series(normalize_components(df, cvss_col=cvss_col, epss_col=epss_col, kev_col=kev_col)[:, 2],
                    index=df.index)
    data = {"cvss": pd.to_numeric(df[cvss_col], errors="coerce"),
            "epss": pd.to_numeric(df[epss_col], errors="coerce"), "kev": kev}
    rows = []
    for a, b in (("cvss", "epss"), ("cvss", "kev"), ("epss", "kev")):
        pair = pd.concat([data[a], data[b]], axis=1, keys=[a, b]).dropna()
        ok = len(pair) >= 3 and pair[a].nunique() > 1 and pair[b].nunique() > 1
        res = stats.spearmanr(pair[a], pair[b]) if ok else None
        rows.append({"pair": f"{a} vs {b}", "n": len(pair),
                     "spearman": float(res.statistic) if res else np.nan,
                     "p_value": float(res.pvalue) if res else np.nan})
    return pd.DataFrame(rows)


# ------------------------------------------------------------------ weight sensitivity
def weight_grid(step: float = 0.1) -> list[dict[str, float]]:
    """All weight vectors on the simplex with the given step (deterministic order)."""
    n = round(1 / step)
    if abs(n * step - 1) > 1e-9 or n < 1:
        raise ScoringError("step must divide 1.0 exactly (e.g. 0.1, 0.05, 0.25)")
    grid = []
    for i in range(n + 1):
        for j in range(n + 1 - i):
            grid.append({"cvss": i / n, "epss": j / n, "kev": (n - i - j) / n})
    return grid


def _top_ids(scores: np.ndarray, ids: np.ndarray, n: int) -> set:
    order = np.lexsort((ids, -np.nan_to_num(scores, nan=-1.0)))
    return set(ids[order][:n][~np.isnan(scores[order][:n])])


def weight_sensitivity(df: pd.DataFrame, base_weights: Optional[Mapping[str, float]] = None, step: float = 0.1,
                       top_n: int = 50, thresholds: Optional[Mapping[str, float]] = None,
                       id_col: str = "cve_id", **column_kwargs) -> pd.DataFrame:
    """Compare every simplex weight vector against the base weights.

    Columns: weights, ``spearman_vs_base`` (CVEs scored by both), ``top_n_overlap`` (share of the
    base top-N retained), ``n_level_changes`` (CVEs whose category differs from base),
    ``n_scored``. Vectors that ignore a component leave CVEs missing only that component unscored.
    """
    base = validate_weights(base_weights or DEFAULT_WEIGHTS)
    norm = normalize_components(df, **column_kwargs)
    ids = df[id_col].astype(str).to_numpy()
    base_score = score_matrix(norm, base)["score"]
    base_level = classify_scores(pd.Series(base_score), thresholds).astype(str).to_numpy()
    base_top = _top_ids(base_score, ids, top_n)
    rows = []
    for w in weight_grid(step):
        s = score_matrix(norm, w)["score"]
        both = ~np.isnan(s) & ~np.isnan(base_score)
        rho = np.nan
        if both.sum() >= 3 and np.nanstd(s[both]) > 0 and np.nanstd(base_score[both]) > 0:
            rho = float(stats.spearmanr(s[both], base_score[both]).statistic)
        level = classify_scores(pd.Series(s), thresholds).astype(str).to_numpy()
        rows.append({**{f"w_{k}": v for k, v in w.items()}, "spearman_vs_base": rho,
                     "top_n_overlap": len(_top_ids(s, ids, top_n) & base_top) / max(1, len(base_top)),
                     "n_level_changes": int((level != base_level).sum()), "n_scored": int((~np.isnan(s)).sum())})
    return pd.DataFrame(rows)


def rank_stability(df: pd.DataFrame, step: float = 0.1, top_n: int = 50, id_col: str = "cve_id",
                   **column_kwargs) -> pd.DataFrame:
    """Per-CVE rank range across all weight vectors on the grid (lower range = more robust).

    ``share_in_top_n`` = fraction of ALL vectors in which the CVE ranks in the top-N;
    ``n_vectors_scored`` = vectors under which it had a usable score.
    """
    norm = normalize_components(df, **column_kwargs)
    grid = weight_grid(step)
    ranks = np.column_stack([rank_scores(pd.Series(score_matrix(norm, w)["score"])).to_numpy() for w in grid])
    r = pd.DataFrame(ranks)
    out = pd.DataFrame({id_col: df[id_col].to_numpy(), "rank_min": r.min(axis=1).to_numpy(),
                        "rank_median": r.median(axis=1).to_numpy(), "rank_max": r.max(axis=1).to_numpy(),
                        "n_vectors_scored": r.notna().sum(axis=1).to_numpy(),
                        "share_in_top_n": (r <= top_n).sum(axis=1).to_numpy() / len(grid)})
    out["rank_range"] = out["rank_max"] - out["rank_min"]
    return out
