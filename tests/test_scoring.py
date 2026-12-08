"""Scoring and prioritization tests. ALL DATA IS SYNTHETIC AND FOR TESTING ONLY."""
import numpy as np
import pandas as pd
import pytest

from src.risk import prioritization as pr
from src.risk import scoring as sc
from src.risk.scoring import ScoringError


def frame(cvss, epss, kev, ids=None):
    n = len(cvss)
    return pd.DataFrame({"cve_id": ids or [f"CVE-2099-{i:04d}" for i in range(n)], "cvss": cvss, "epss": epss,
                         "is_kev": pd.array(kev, dtype="boolean")})


# ---------------- hand-computed values ----------------
def test_full_model_hand_computed():
    r = sc.calculate_risk_score(frame([9.8], [0.5], [True]))
    assert r.loc[0, "cyber_risk_score"] == pytest.approx(0.3 * 98 + 0.3 * 50 + 0.4 * 100)  # 84.4
    assert r.loc[0, "risk_level"] == "Critical" and r.loc[0, "data_completeness"] == 1.0


def test_missing_cvss_renormalizes_over_available_weights():
    r = sc.calculate_risk_score(frame([np.nan], [0.5], [True]))
    assert r.loc[0, "cyber_risk_score"] == pytest.approx((0.3 * 50 + 0.4 * 100) / 0.7)
    assert r.loc[0, "data_completeness"] == pytest.approx(2 / 3)


def test_single_component_equals_its_normalized_value():
    r = sc.calculate_risk_score(frame([np.nan], [0.37], [pd.NA]))
    assert r.loc[0, "cyber_risk_score"] == pytest.approx(37.0) and r.loc[0, "data_completeness"] == pytest.approx(1 / 3)


def test_all_missing_is_unclassified_with_nan_score():
    r = sc.calculate_risk_score(frame([np.nan], [np.nan], [pd.NA]))
    assert np.isnan(r.loc[0, "cyber_risk_score"]) and r.loc[0, "risk_level"] == "Unclassified"
    assert r.loc[0, "data_completeness"] == 0.0 and r["contribution_cvss"].isna().all()


def test_missing_kev_is_not_false():
    unknown = sc.calculate_risk_score(frame([10.0], [np.nan], [pd.NA])).loc[0, "cyber_risk_score"]
    known_false = sc.calculate_risk_score(frame([10.0], [np.nan], [False])).loc[0, "cyber_risk_score"]
    assert unknown == pytest.approx(100.0)                         # KEV excluded
    assert known_false == pytest.approx(0.3 * 100 / 0.7)           # KEV counted as 0 -> lowers score
    assert unknown != known_false


def test_kev_accepts_object_dtype_with_none_and_ints():
    df = pd.DataFrame({"cvss": [5.0] * 4, "epss": [0.5] * 4, "is_kev": [True, False, None, 1]})
    r = sc.calculate_risk_score(df)
    assert r["kev_norm"].tolist()[:2] == [100.0, 0.0] and np.isnan(r["kev_norm"].iloc[2]) and r["kev_norm"].iloc[3] == 100.0


# ---------------- range, invariants ----------------
def test_scores_always_between_0_and_100_with_random_missingness():
    rng = np.random.default_rng(0)
    n = 5000
    cvss = np.where(rng.random(n) < .2, np.nan, rng.uniform(0, 10, n))
    epss = np.where(rng.random(n) < .2, np.nan, rng.uniform(0, 1, n))
    kev = pd.array(rng.choice([True, False, None], n), dtype="boolean")
    for w in [sc.DEFAULT_WEIGHTS, *sc.DEFAULT_SCENARIOS.values(), *pr.weight_grid(0.25)]:
        s = sc.calculate_risk_score(frame(cvss, epss, kev), w)["cyber_risk_score"].dropna()
        assert s.between(0, 100).all()


def test_extreme_inputs_reach_exactly_0_and_100():
    s = sc.calculate_risk_score(frame([0.0, 10.0], [0.0, 1.0], [False, True]))["cyber_risk_score"]
    assert s.tolist() == [0.0, 100.0]


def test_contributions_sum_to_score_and_effective_weights_sum_to_one():
    r = sc.calculate_risk_score(frame([9.0, np.nan, 5.0], [0.2, 0.9, np.nan], [True, pd.NA, False]))
    contrib = r[[f"contribution_{c}" for c in sc.COMPONENTS]].sum(axis=1)
    assert np.allclose(contrib, r["cyber_risk_score"], atol=1e-8)
    assert np.allclose(r[[f"effective_weight_{c}" for c in sc.COMPONENTS]].sum(axis=1), 1.0)


def test_input_dataframe_not_mutated():
    df = frame([5.0], [0.5], [True]); before = df.copy()
    sc.calculate_risk_score(df)
    pd.testing.assert_frame_equal(df, before)


# ---------------- invalid values ----------------
@pytest.mark.parametrize("cvss,epss,kev", [
    ([11.0], [0.5], [True]), ([-0.1], [0.5], [True]), ([np.inf], [0.5], [True]), (["abc"], [0.5], [True]),
    ([5.0], [1.5], [True]), ([5.0], [-0.2], [True]), ([5.0], [np.inf], [True]),
])
def test_invalid_numeric_values_are_rejected(cvss, epss, kev):
    df = pd.DataFrame({"cvss": cvss, "epss": epss, "is_kev": pd.array(kev, dtype="boolean")})
    with pytest.raises(ScoringError, match="invalid value"):
        sc.calculate_risk_score(df)


@pytest.mark.parametrize("bad", ["yes", 2, "True", -1])
def test_invalid_kev_values_are_rejected(bad):
    df = pd.DataFrame({"cvss": [5.0], "epss": [0.5], "is_kev": [bad]})
    with pytest.raises(ScoringError, match="is_kev"):
        sc.calculate_risk_score(df)


def test_coerce_mode_turns_invalid_into_missing_explicitly():
    df = pd.DataFrame({"cvss": [11.0], "epss": [0.5], "is_kev": [None]})
    r = sc.calculate_risk_score(df, invalid="coerce")
    assert np.isnan(r.loc[0, "cvss_norm"]) and r.loc[0, "cyber_risk_score"] == pytest.approx(50.0)


def test_missing_columns_and_bad_mode_rejected():
    with pytest.raises(ScoringError, match="missing required columns"):
        sc.calculate_risk_score(pd.DataFrame({"cvss": [1.0]}))
    with pytest.raises(ScoringError, match="invalid must be"):
        sc.calculate_risk_score(frame([1.0], [0.1], [True]), invalid="ignore")


# ---------------- weights / thresholds ----------------
@pytest.mark.parametrize("w", [
    {"cvss": 0.5, "epss": 0.5, "kev": 0.5}, {"cvss": -0.1, "epss": 0.6, "kev": 0.5},
    {"cvss": 0.5, "epss": 0.5}, {"cvss": 0.3, "epss": 0.3, "kev": 0.4, "x": 0.0},
    {"cvss": float("nan"), "epss": 0.5, "kev": 0.5}, {"cvss": "a", "epss": 0.5, "kev": 0.5},
    {"cvss": 0.0, "epss": 0.0, "kev": 0.0}, {"cvss": True, "epss": 0.0, "kev": 0.0}, [0.3, 0.3, 0.4],
])
def test_invalid_weights_rejected(w):
    with pytest.raises(ScoringError):
        sc.validate_weights(w)
    with pytest.raises(ScoringError):
        sc.calculate_risk_score(frame([5.0], [0.5], [True]), w)


@pytest.mark.parametrize("t", [{"critical": 60, "high": 80, "medium": 40}, {"critical": 101, "high": 60, "medium": 40},
                               {"critical": 80, "high": 60}, {"critical": 80, "high": 60, "medium": 0},
                               {"critical": "x", "high": 60, "medium": 40}])
def test_invalid_thresholds_rejected(t):
    with pytest.raises(ScoringError):
        sc.validate_thresholds(t)


def test_settings_load_from_config_yaml():
    s = sc.load_scoring_settings()
    assert s.weights == sc.DEFAULT_WEIGHTS and set(s.scenarios) == set(sc.DEFAULT_SCENARIOS)
    assert s.scenarios == sc.DEFAULT_SCENARIOS and s.thresholds == sc.DEFAULT_THRESHOLDS
    with pytest.raises(ScoringError, match="missing scoring setting"):
        sc.load_scoring_settings({"scoring": {}})


# ---------------- categories ----------------
@pytest.mark.parametrize("score,level", [(100, "Critical"), (80, "Critical"), (79.99, "High"), (60, "High"),
                                          (59.99, "Medium"), (40, "Medium"), (39.99, "Low"), (0, "Low"),
                                          (np.nan, "Unclassified")])
def test_category_boundaries(score, level):
    assert sc.classify_scores(pd.Series([score])).iloc[0] == level


@pytest.mark.parametrize("epss,level", [(0.8, "Critical"), (0.6, "High"), (0.4, "Medium"), (0.39, "Low")])
def test_boundaries_hold_through_full_pipeline_floating_point(epss, level):
    r = sc.calculate_risk_score(frame([np.nan], [epss], [pd.NA]))
    assert r.loc[0, "risk_level"] == level


def test_risk_level_is_ordered_categorical():
    r = sc.calculate_risk_score(frame([9.0, 1.0], [0.9, 0.0], [True, False]))
    assert list(r["risk_level"].cat.categories) == sc.RISK_LEVELS and r["risk_level"].cat.ordered


# ---------------- scenarios ----------------
def test_scenario_formulas():
    df = frame([8.0], [0.4], [True])
    s = pr.score_scenarios(df).iloc[0]
    assert s["model_a_cvss_only_score"] == pytest.approx(80.0)
    assert s["model_b_cvss_epss_score"] == pytest.approx(60.0)
    assert s["model_c_full_score"] == pytest.approx(0.3 * 80 + 0.3 * 40 + 0.4 * 100)


def test_zero_weight_component_is_ignored_but_unusable_rows_unclassified():
    df = frame([np.nan, 6.0], [0.9, np.nan], [True, True])
    s = pr.score_scenarios(df)
    assert np.isnan(s.loc[0, "model_a_cvss_only_score"]) and s.loc[0, "model_a_cvss_only_level"] == "Unclassified"
    assert s.loc[0, "data_completeness"] == pytest.approx(2 / 3)       # completeness is about data, not the model
    assert s.loc[1, "model_a_cvss_only_score"] == pytest.approx(60.0)


# ---------------- explanation ----------------
def test_explain_score_breakdown():
    r = sc.calculate_risk_score(frame([np.nan], [0.5], [True]))
    e = sc.explain_score(r.iloc[0])
    assert e["score"] == pytest.approx(78.5714286, abs=1e-6) and e["risk_level"] == "High"
    cvss = next(c for c in e["components"] if c["component"] == "cvss")
    assert cvss["available"] is False and cvss["contribution"] is None
    assert any("not treated as zero" in n for n in e["notes"]) and "Experimental" in e["disclaimer"]
    unclassified = sc.explain_score(sc.calculate_risk_score(frame([np.nan], [np.nan], [pd.NA])).iloc[0])
    assert unclassified["score"] is None and "Unclassified" in unclassified["formula"]


# ---------------- prioritization ----------------
@pytest.fixture
def scored():
    rng = np.random.default_rng(1)
    n = 300
    df = frame(np.where(rng.random(n) < .1, np.nan, rng.uniform(1, 10, n)),
               np.where(rng.random(n) < .1, np.nan, rng.beta(0.3, 3, n)),
               rng.choice([True, False, None], n, p=[.1, .8, .1]))
    return pr.score_scenarios(df)


KEYS = list(sc.DEFAULT_SCENARIOS)


def test_rank_ties_share_minimum_rank_and_nan_unranked():
    r = pr.rank_scores(pd.Series([90.0, 90.0, 10.0, np.nan]))
    assert r.tolist()[:3] == [1.0, 1.0, 3.0] and np.isnan(r.iloc[3])


def test_rank_correlation_identity_reverse_and_degenerate():
    df = pd.DataFrame({"a_score": [1.0, 2, 3, 4], "b_score": [4.0, 3, 2, 1], "c_score": [1.0, 2, 3, 4], "d_score": [5.0] * 4})
    assert pr.compare_rankings(df, "a", "c")["spearman"] == pytest.approx(1.0)
    assert pr.compare_rankings(df, "a", "b")["spearman"] == pytest.approx(-1.0)
    assert np.isnan(pr.compare_rankings(df, "a", "d")["spearman"])


def test_correlation_matrix_is_symmetric_with_unit_diagonal(scored):
    m = pr.rank_correlation_matrix(scored, KEYS)
    assert np.allclose(np.diag(m), 1.0) and np.allclose(m, m.T)
    assert pr.rank_correlation_matrix(scored, KEYS, "kendall_tau_b").shape == (3, 3)
    with pytest.raises(ValueError):
        pr.rank_correlation_matrix(scored, KEYS, "pearson")


def test_transitions_counts_add_up(scored):
    t = pr.category_transitions(scored, KEYS[0], KEYS[2])
    assert t.to_numpy().sum() == len(scored) and list(t.index) == sc.RISK_LEVELS


def test_level_movements_classification():
    df = frame([5.0, 9.0, np.nan, np.nan, 5.0], [0.5, 0.9, 0.5, np.nan, 0.5], [True, False, True, pd.NA, False])
    s = pr.score_scenarios(df)
    mv = pr.level_movements(s, "model_a_cvss_only", "model_c_full")
    assert mv.loc[0, "movement"] == "Promoted"                  # A: 50 Medium -> C: 15+15+40=70 High
    assert mv.loc[1, "movement"] == "Demoted"                   # CVSS 9 (Critical), no KEV, EPSS .9 -> lower
    assert mv.loc[2, "movement"] == "Newly classified"          # no CVSS, but EPSS+KEV
    assert mv.loc[3, "movement"] == "Unclassified in both"
    assert pr.movement_summary(mv).sum() == len(df)
    # Category change and rank change are different things: A is promoted a level yet keeps rank 2
    # (B drops below it, newly classified C enters above it); demotions show negative rank_change.
    assert mv.loc[0, "rank_change"] == 0 and mv.loc[1, "rank_change"] == -2
    assert np.isnan(mv.loc[2, "rank_change"])                    # no rank in model A


def test_top_n_deterministic_with_ties_and_unscored_excluded():
    df = pd.DataFrame({"cve_id": ["B", "A", "C", "D"], "m_score": [50.0, 50.0, 10.0, np.nan]})
    assert pr.top_n_table(df, "m", 2)["cve_id"].tolist() == ["A", "B"]
    assert "D" not in pr.top_n_table(df, "m", 10)["cve_id"].tolist()


def test_top_n_overlap_diagonal_and_bounds(scored):
    m = pr.top_n_overlap(scored, KEYS, 20)
    assert (np.diag(m) == 20).all() and (m.to_numpy() <= 20).all()


def test_distribution_summary_counts_unclassified(scored):
    d = pr.score_distribution_summary(scored, KEYS)
    assert list(d.index) == KEYS and (d["n_unclassified"] == scored[[f"{k}_score" for k in KEYS]].isna().sum().to_numpy()).all()


def test_signal_correlations_shape_and_degenerate_handling():
    df = frame([1.0, 5, 9, 3, 7], [0.1, 0.4, 0.9, 0.2, 0.6], [False, False, True, False, True])
    c = pr.signal_correlations(df)
    assert list(c["pair"]) == ["cvss vs epss", "cvss vs kev", "epss vs kev"] and (c["n"] == 5).all()
    assert c.loc[0, "spearman"] > 0.9
    const = pr.signal_correlations(frame([1.0] * 4, [0.1, 0.2, 0.3, 0.4], [True] * 4))
    assert const["spearman"].isna().all()


def test_weight_grid_properties():
    g = pr.weight_grid(0.1)
    assert len(g) == 66 and all(abs(sum(w.values()) - 1) < 1e-9 for w in g)
    assert len(pr.weight_grid(0.25)) == 15
    with pytest.raises(ScoringError):
        pr.weight_grid(0.3)


def test_weight_sensitivity_base_vector_is_identical_to_itself(scored):
    s = pr.weight_sensitivity(scored, top_n=20)
    base = s[(s.w_cvss == 0.3) & (s.w_epss == 0.3) & (s.w_kev == 0.4)].iloc[0]
    assert len(s) == 66 and base.spearman_vs_base == pytest.approx(1.0)
    assert base.top_n_overlap == 1.0 and base.n_level_changes == 0
    far = s[(s.w_cvss == 1.0)].iloc[0]
    assert far.n_level_changes > 0 and far.top_n_overlap < 1.0


def test_rank_stability_and_determinism(scored):
    a = pr.rank_stability(scored, top_n=20)
    b = pr.rank_stability(scored, top_n=20)
    pd.testing.assert_frame_equal(a, b)
    assert len(a) == len(scored) and (a["rank_range"].dropna() >= 0).all() and a["share_in_top_n"].between(0, 1).all()
