"""Tests for notebook support, statistics, charts and partial-KEV integration.
SYNTHETIC test data only (CVE-2099-*); never mixed with research datasets."""
import copy
import json
import math

import numpy as np
import pandas as pd
import pytest

from src.common import load_config
from src.notebook_support import (DataContext, MissingDataError, current_mode, ensure_cross_source_signal,
                                  load_analysis_dataset, resolve_context, show_banner, signal_overlap_summary,
                                  synthetic_validation_dataset)
from src.processing import cleaning as cl
from src.processing import integration as integ
from src.risk import statistics as rs
from src.visualization import charts
from tests.synthetic import epss_gz, kev_payload, nvd_item


# ---------------- mode / context resolution ----------------
@pytest.fixture
def cfg_tmp(tmp_path):
    cfg = copy.deepcopy(load_config())
    for mode in ("samples", "full"):
        cfg["notebooks"][mode]["root"] = str(tmp_path / mode)
        (tmp_path / mode).mkdir()
    cfg["notebooks"]["out_dirs"] = {"samples": str(tmp_path / "out_s"), "full": str(tmp_path / "out_f")}
    cfg["paths"]["raw_nvd"] = str(tmp_path / "raw" / "nvd")
    return cfg


def test_mode_from_config_env_and_invalid(monkeypatch, cfg_tmp):
    monkeypatch.delenv("CRI_DATA_MODE", raising=False)
    cfg_tmp["notebooks"]["data_mode"] = "full"
    assert current_mode(cfg_tmp) == "full"
    monkeypatch.setenv("CRI_DATA_MODE", "SAMPLES")
    assert current_mode(cfg_tmp) == "samples"            # env overrides config; case-insensitive
    monkeypatch.setenv("CRI_DATA_MODE", "bogus")
    with pytest.raises(ValueError):
        current_mode(cfg_tmp)


def test_full_mode_missing_data_error_lists_commands(monkeypatch, cfg_tmp):
    monkeypatch.delenv("CRI_DATA_MODE", raising=False)
    with pytest.raises(MissingDataError) as e:
        resolve_context(required=("nvd", "kev", "epss"), cfg=cfg_tmp, mode="full")
    msg = str(e.value)
    for cmd in ("python -m src.ingestion.nvd", "python -m src.ingestion.kev", "python -m src.ingestion.epss", "CRI_DATA_MODE=samples"):
        assert cmd in msg


def test_resolve_finds_files_by_glob_and_sample_files_are_excluded_in_full_mode(cfg_tmp, tmp_path):
    full = tmp_path / "full"
    for name in ("nvd_cves_90d.jsonl", "known_exploited_vulnerabilities.json", "epss_scores-2099-01-01.csv", "epss_scores-2099-01-02.sample.csv"):
        (full / name).write_text("x")
    ctx = resolve_context(("nvd", "kev", "epss"), cfg=cfg_tmp, mode="full")
    assert ctx.files["epss"].name == "epss_scores-2099-01-01.csv"            # .sample file ignored in full mode
    assert ctx.out_dir == tmp_path / "out_f" and not ctx.is_sample and ctx.tag == ""


def test_samples_mode_context_tags_titles_and_separate_out_dir(cfg_tmp, tmp_path):
    (tmp_path / "samples" / "nvd_cves_90d.sample.jsonl").write_text("x")
    ctx = resolve_context(("nvd",), cfg=cfg_tmp, mode="samples")
    assert ctx.is_sample and "SAMPLE" in ctx.title("Chart") and ctx.out_dir == tmp_path / "out_s"
    assert ctx.out_dir != tmp_path / "out_f"


def test_full_mode_falls_back_to_raw_ingestion_dirs(cfg_tmp, tmp_path):
    raw = tmp_path / "raw" / "nvd"; raw.mkdir(parents=True)
    (raw / "nvd_20990101T000000Z.json").write_text("{}")
    assert resolve_context(("nvd",), cfg=cfg_tmp, mode="full").files["nvd"].parent == raw


def test_load_analysis_dataset_missing_gives_actionable_hint(cfg_tmp):
    ctx = resolve_context((), cfg=cfg_tmp, mode="full")
    with pytest.raises(MissingDataError, match="python -m src.ingestion.nvd"):
        load_analysis_dataset(ctx)
    ctx_s = resolve_context((), cfg=cfg_tmp, mode="samples")
    with pytest.raises(MissingDataError, match="02_data_cleaning"):
        load_analysis_dataset(ctx_s)


# ---------------- synthetic fallback guard rails ----------------
def test_synthetic_dataset_is_explicitly_synthetic_and_deterministic():
    a, b = synthetic_validation_dataset(), synthetic_validation_dataset()
    pd.testing.assert_frame_equal(a, b)
    assert a["cve_id"].str.startswith("CVE-2099-").all() and (a["dataset_origin"] == "SYNTHETIC_CODE_VALIDATION").all()
    assert a["cvss"].dropna().between(0, 10).all() and a["epss"].dropna().between(0, 1).all()
    assert str(a["is_kev"].dtype) == "boolean"


def sparse_real_df():
    return pd.DataFrame({"cve_id": [f"CVE-2099-{i}" for i in range(50)], "cvss": 5.0, "epss": np.nan,
                         "is_kev": pd.array([pd.NA] * 50, dtype="boolean")})


def test_samples_mode_switches_to_flagged_synthetic_when_signal_sparse(cfg_tmp):
    ctx = resolve_context((), cfg=cfg_tmp, mode="samples")
    new_ctx, df = ensure_cross_source_signal(ctx, sparse_real_df())
    assert new_ctx.synthetic_in_use and "SYNTHETIC" in new_ctx.title("x") and (df["dataset_origin"] == "SYNTHETIC_CODE_VALIDATION").all()
    assert (ctx.out_dir / "vulnerabilities_SYNTHETIC_validation.parquet").exists()
    assert not ctx.synthetic_in_use                                          # original context untouched


def test_full_mode_never_substitutes_synthetic_data(cfg_tmp, capsys):
    ctx = resolve_context((), cfg=cfg_tmp, mode="full")
    real = sparse_real_df()
    new_ctx, df = ensure_cross_source_signal(ctx, real)
    assert df is real and not new_ctx.synthetic_in_use and "WARNING" in capsys.readouterr().out


def test_dense_real_signal_is_left_untouched(cfg_tmp):
    ctx = resolve_context((), cfg=cfg_tmp, mode="samples")
    real = synthetic_validation_dataset(600).drop(columns="dataset_origin")
    new_ctx, df = ensure_cross_source_signal(ctx, real)
    assert df is real and not new_ctx.synthetic_in_use
    assert signal_overlap_summary(real)["kev_true"] > 5


def test_banner_runs_for_every_state(cfg_tmp, capsys):
    ctx = resolve_context((), cfg=cfg_tmp, mode="samples")
    for c in (ctx, DataContext(**{**ctx.__dict__, "synthetic_in_use": True}), resolve_context((), cfg=cfg_tmp, mode="full")):
        show_banner(c)


# ---------------- integration with a partial KEV sample ----------------
def test_partial_kev_makes_absent_cves_unknown_not_false():
    nvd, _ = cl.clean_nvd(pd.DataFrame([nvd_row for nvd_row in map(__import__("src.ingestion.nvd", fromlist=["x"]).parse_cve,
                                                                  [nvd_item("CVE-2099-0001"), nvd_item("CVE-2099-0002")])]))
    from src.ingestion import kev as kev_ing
    kev, _ = cl.clean_kev(kev_ing.parse_kev(kev_payload(1)))                    # lists CVE-2099-0001
    partial = integ.integrate(nvd, kev, None, kev_complete=False).set_index("cve_id")["is_kev"]
    complete = integ.integrate(nvd, kev, None, kev_complete=True).set_index("cve_id")["is_kev"]
    assert partial["CVE-2099-0001"] == True and pd.isna(partial["CVE-2099-0002"])    # noqa: E712
    assert complete["CVE-2099-0001"] == True and complete["CVE-2099-0002"] == False  # noqa: E712
    assert str(partial.dtype) == "boolean"


def test_build_from_files_records_origin_and_partial_flag(tmp_path):
    (tmp_path / "n.jsonl").write_text("\n".join(json.dumps(nvd_item(f"CVE-2099-{i:04d}")) for i in (1, 2)))
    payload = kev_payload(1); payload["sample_metadata"] = {"original_count": 99}
    (tmp_path / "k.json").write_text(json.dumps(payload))
    (tmp_path / "e.csv").write_bytes(__import__("gzip").decompress(epss_gz(["CVE-2099-0001,0.4,0.9"])))
    out = tmp_path / "out"
    df = integ.build_from_files(tmp_path / "n.jsonl", tmp_path / "k.json", tmp_path / "e.csv", out_dir=out, origin="samples")
    meta = json.loads((out / "dataset_metadata.json").read_text())
    assert meta["data_origin"] == "samples" and meta["coverage"]["kev_complete"] is False
    assert any("SAMPLES" in n for n in meta["notes"]) and meta["coverage"]["cves_kev_unknown"] == 1
    assert df.set_index("cve_id").loc["CVE-2099-0001", "is_kev"] == True    # noqa: E712
    assert df.set_index("cve_id").loc["CVE-2099-0001", "epss"] == 0.4


# ---------------- statistics ----------------
def test_mann_whitney_effect_size_known_cases():
    low = rs.mann_whitney([1, 2, 3], [4, 5, 6])
    assert low["U"] == 0 and low["cliffs_delta"] == -1 and low["magnitude"] == "large"
    assert rs.mann_whitney([4, 5, 6], [1, 2, 3])["cliffs_delta"] == 1
    assert rs.mann_whitney([1, 2, 3], [1, 2, 3])["cliffs_delta"] == pytest.approx(0) and rs.mann_whitney([1, 2, 3], [1, 2, 3])["magnitude"] == "negligible"
    assert rs.mann_whitney([1, np.nan, 3], [2, None, 4])["n_a"] == 2                                   # NaN ignored
    with pytest.raises(ValueError):
        rs.mann_whitney([], [1])


@pytest.mark.parametrize("d,label", [(0.1, "negligible"), (0.2, "small"), (-0.4, "medium"), (0.8, "large")])
def test_cliffs_delta_magnitude(d, label):
    assert rs.cliffs_delta_magnitude(d) == label


def test_group_size_guard_counts_only_non_missing():
    assert rs.group_sizes_ok(list(range(10)), list(range(10)), 10)
    assert not rs.group_sizes_ok([1] * 9 + [np.nan], list(range(10)), 10)


def test_bootstrap_is_deterministic_and_brackets_estimate():
    a, b = np.arange(50, dtype=float), np.arange(50, dtype=float) + 10
    r1, r2 = rs.median_difference_ci(a, b, 500, 7), rs.median_difference_ci(a, b, 500, 7)
    assert r1 == r2 and r1[1] <= r1[0] <= r1[2] and r1[0] == -10
    with pytest.raises(ValueError):
        rs.median_difference_ci([1], [1, 2])


def test_spearman_ci_and_degenerate_cases():
    x = np.arange(40.0); y = x + np.random.default_rng(0).normal(0, 3, 40)
    r = rs.spearman_ci(x, y)
    assert r["n"] == 40 and r["ci_low"] < r["rho"] < r["ci_high"] and r["rho"] > 0.9
    assert math.isnan(rs.spearman_ci([1, 1, 1, 1, 1], [1, 2, 3, 4, 5])["rho"])
    assert math.isnan(rs.spearman_ci([1, 2], [1, 2])["rho"])
    assert rs.spearman_ci(x, x)["rho"] == 1 and math.isnan(rs.spearman_ci(x, x)["ci_low"])


def test_wilson_interval_properties():
    p, lo, hi = rs.wilson_interval(10, 100)
    assert p == 0.1 and 0 < lo < p < hi < 1
    assert rs.wilson_interval(0, 10)[1] == 0 and rs.wilson_interval(10, 10)[2] == 1
    for bad in ((1, 0), (5, 3), (-1, 5)):
        with pytest.raises(ValueError):
            rs.wilson_interval(*bad)


# ---------------- charts ----------------
def test_all_charts_build_and_respect_color_semantics():
    from src.risk import prioritization as pr
    df = synthetic_validation_dataset(300)
    sc = pr.score_scenarios(df)
    figs = [charts.hist_cvss(df), charts.hist_epss(df), charts.scatter_cvss_epss(df), charts.kev_comparison(df), charts.kev_comparison(df, "cvss"),
            charts.timeline(df), charts.cwe_bar(df), charts.risk_hist(sc, "model_c_full_score"), charts.risk_category_bar(sc, "model_c_full_level"),
            charts.model_rank_scatter(sc, "model_a_cvss_only", "model_c_full"), charts.sensitivity_chart(pr.weight_sensitivity(df, top_n=20))]
    assert all(len(f.data) >= 1 for f in figs)
    bar = charts.risk_category_bar(sc, "model_c_full_level")
    assert dict(zip(bar.data[0].x, bar.data[0].marker.color)) == charts.RISK_COLORS
    assert charts.RISK_COLORS["Critical"] == "#EF4444" and charts.RISK_COLORS["Unclassified"] == "#9CA3AF"


def test_charts_handle_empty_or_unknown_kev_without_error():
    df = synthetic_validation_dataset(50).assign(is_kev=pd.array([pd.NA] * 50, dtype="boolean"))
    assert len(charts.kev_comparison(df).data) == 0                      # unknown KEV is not plotted as "not in KEV"
    assert set(charts.kev_label(df["is_kev"])) == {"KEV status unknown"}
    assert len(charts.scatter_cvss_epss(df.iloc[0:0]).data) == 0


def test_business_charts():
    cost = pd.DataFrame({"year": [2098, 2099], "value": [4.0, 4.5]})
    ind = pd.DataFrame({"industry": ["A", "B"], "value": [1.0, 2.0]})
    assert len(charts.cost_evolution(cost).data) == 1 and charts.industry_comparison(ind).data[0].y[-1] == "B"


def test_finding_labels_cannot_present_sample_or_synthetic_output_as_a_finding(cfg_tmp, capsys):
    from src.notebook_support import finding
    s = resolve_context((), cfg=cfg_tmp, mode="samples")
    f = resolve_context((), cfg=cfg_tmp, mode="full")
    finding(s, "a"); finding(DataContext(**{**s.__dict__, "synthetic_in_use": True}), "b"); finding(f, "c")
    out = capsys.readouterr().out.splitlines()
    assert out[0] == "[NOT A FINDING - sample run] a"
    assert out[1] == "[NOT A FINDING - synthetic code-validation data] b"
    assert out[2] == "[Observation] c"


def test_cvss_severity_band_boundaries_and_missing():
    s = charts.cvss_severity_band(pd.Series([np.nan, 0, 0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10.0]))
    assert s.astype(str).tolist() == ["No CVSS", "None", "Low", "Low", "Medium", "Medium", "High", "High", "Critical", "Critical"]
    assert list(s.cat.categories) == charts.SEVERITY_ORDER and s.cat.ordered
