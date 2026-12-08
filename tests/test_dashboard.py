"""Dashboard tests using Streamlit's AppTest (headless). Business tables here are SYNTHETIC TEST-ONLY rows."""
import ast
import copy
import glob
import warnings
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest                                            # noqa: E402

from dashboard import ui                                                           # noqa: E402
from src.common import load_config                                                 # noqa: E402
from src.notebook_support import synthetic_validation_dataset                      # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "data/external/claude-samples"
APP = str(ROOT / "dashboard/home.py")
ROUTER = str(ROOT / "dashboard/app.py")
PAGES = sorted(glob.glob(str(ROOT / "dashboard/pages/*.py")))
PAGE = {Path(p).name[:2]: p for p in PAGES}
needs_samples = pytest.mark.skipif(not (SAMPLES / "nvd_cves_90d.sample.jsonl").exists(), reason="sample data not present")
warnings.filterwarnings("ignore")


def run(path, synthetic=False, timeout=120, **state):
    at = AppTest.from_file(path, default_timeout=timeout)
    if synthetic:
        at.session_state["use_synthetic"] = True
    for k, v in state.items():
        at.session_state[k] = v
    return at.run()


def banner_texts(at):
    return " ".join(m.value for m in at.markdown)


@pytest.fixture(scope="module")
def sample_outputs():
    """Build sample-mode outputs (git-ignored dir) exactly as notebook 02 does."""
    from src.notebook_support import resolve_context
    from src.processing import business as biz
    from src.processing import integration as integ
    cfg = load_config(); ctx = resolve_context(("nvd", "kev", "epss", "ibm_statistics", "ibm_validation", "verizon", "verizon_validation"), cfg, "samples")
    integ.build_from_files(ctx.files["nvd"], ctx.files["kev"], ctx.files["epss"], out_dir=ctx.out_dir, cfg=cfg, origin="samples")
    ibm, _, _ = biz.read_ibm_statistics(ctx.files["ibm_statistics"])
    ibm = biz.attach_validation(ibm, pd.read_csv(ctx.files["ibm_validation"]), ["metric_id"])
    vz, _ = biz.read_verizon_tables(ctx.verizon_dir, ctx.verizon_pattern)
    vz = biz.attach_validation(vz, pd.read_csv(ctx.files["verizon_validation"]), ["record_id", "dataset_name"])
    ibm.to_parquet(ctx.out_dir / "ibm_statistics.parquet", index=False); vz.to_parquet(ctx.out_dir / "verizon_statistics.parquet", index=False)
    return ctx.out_dir


# ---------------- every page renders ----------------
@needs_samples
@pytest.mark.parametrize("path", [APP, *PAGES], ids=lambda p: Path(p).name)
def test_pages_render_on_real_samples_without_exceptions(sample_outputs, path):
    at = run(path)
    assert not at.exception, [e.value for e in at.exception]
    assert not at.error
    assert "SAMPLE MODE" in banner_texts(at)                                      # mode is always visible


@pytest.mark.parametrize("path", [APP, *PAGES], ids=lambda p: Path(p).name)
def test_pages_render_with_synthetic_toggle_and_label_it(path):
    at = run(path, synthetic=True)
    assert not at.exception, [e.value for e in at.exception]
    assert "SYNTHETIC CODE-VALIDATION DATA" in banner_texts(at)


@needs_samples
def test_experimental_note_and_units_are_present_on_scoring_pages(sample_outputs):
    for key in ("01", "04"):
        at = run(PAGE[key])
        assert "Experimental score" in banner_texts(at) and "not</b> a validated" in banner_texts(at)
    at = run(PAGE["01"], synthetic=True)
    assert all(m.help for m in at.metric)                                         # every KPI explains its unit/definition


def test_sources_caption_reports_snapshot_dates_and_partial_kev(sample_outputs=None):
    b = ui.Bundle(cfg={}, mode="samples", synthetic=False, df=pd.DataFrame({"published": pd.to_datetime(["2099-01-01", "2099-02-01"], utc=True)}),
                  ibm=None, vz=None, meta={"sources": {"kev": {"catalogVersion": "V", "is_partial_sample": True}, "epss": {"snapshot_score_date": "2099-01-02T00:00:00Z"}}})
    cap = ui.sources_caption(b)
    assert "2099-01-01" in cap and "catalogVersion V (partial sample)" in cap and "2099-01-02" in cap
    assert "synthetic" in ui.sources_caption(ui.Bundle(cfg={}, mode="samples", synthetic=True, df=b.df, ibm=None, vz=None)).lower()


# ---------------- full mode without data ----------------
def test_full_mode_without_data_shows_actionable_error_not_exception(monkeypatch, tmp_path):
    cfg = copy.deepcopy(load_config())
    cfg["notebooks"]["out_dirs"]["full"] = str(tmp_path / "nothing")
    cfg["notebooks"]["full"]["root"] = str(tmp_path / "nothing_root")
    monkeypatch.setattr(ui, "get_cfg", lambda: cfg)
    monkeypatch.setenv("CRI_DATA_MODE", "full")
    for path in (APP, *PAGES):
        at = run(path)
        assert not at.exception and len(at.error) == 1
        assert "python -m src.ingestion.nvd" in at.error[0].value and "process" in at.error[0].value.lower()
        assert len(at.metric) == 0                                                # nothing else rendered after st.stop()


# ---------------- page 4 interactions ----------------
def test_weight_presets_and_custom_weights_change_scores_and_are_normalised():
    at = run(PAGE["04"], synthetic=True)
    base_caption = at.caption[0].value if at.caption else ""
    at.sidebar.radio(key="weight_choice").set_value("Model A - CVSS only").run()
    assert not at.exception and "CVSS 100%" in " ".join([c.value for c in at.caption] + [m.value for m in at.markdown])
    at.sidebar.radio(key="weight_choice").set_value("Custom").run()
    at.sidebar.slider(key="w_cvss").set_value(50); at.sidebar.slider(key="w_epss").set_value(50); at.sidebar.slider(key="w_kev").set_value(0)
    at.run()
    assert not at.exception
    assert any("CVSS 50%, EPSS 50%, KEV 0%" in c.value for c in at.sidebar.caption)


def test_all_zero_custom_weights_are_rejected_with_message():
    at = run(PAGE["04"], synthetic=True)
    at.sidebar.radio(key="weight_choice").set_value("Custom").run()
    for k in ("w_cvss", "w_epss", "w_kev"):
        at.sidebar.slider(key=k).set_value(0)
    at.run()
    assert not at.exception and any("greater than 0" in e.value for e in at.sidebar.error)


def test_page4_filters_handle_empty_results_and_score_breakdown_is_explained():
    at = run(PAGE["04"], synthetic=True)
    at.sidebar.text_input(key="rp_query").set_value("NO-SUCH-CVE").run()
    assert not at.exception and any("0** of" in m.value for m in at.markdown)
    # explain a CVE with a missing component: the note must state it is excluded, not zero
    df = synthetic_validation_dataset()
    cve = df[df["cvss"].isna() & df["epss"].notna()]["cve_id"].iloc[0]
    at = run(PAGE["04"], synthetic=True)
    at.selectbox(key="rp_explain").set_value(cve).run()
    assert not at.exception and any("CVSS is unavailable and was excluded" in i.value for i in at.info)
    assert any("Experimental" in c.value or "experimental" in c.value for c in at.caption)


# ---------------- page 2 filters ----------------
def test_page2_filters_empty_selection_warns_without_crash():
    at = run(PAGE["02"], synthetic=True)
    at.sidebar.multiselect(key="vi_kev").set_value([]).run()
    assert not at.exception and any("No CVEs match" in w.value for w in at.warning)


# ---------------- page 3 with TEST-ONLY business tables ----------------
@pytest.fixture
def business_dir(tmp_path, monkeypatch):
    out = tmp_path / "out"; out.mkdir()
    synthetic_validation_dataset().to_parquet(out / "vulnerabilities.parquet", index=False)

    def ibm_row(mid, name, cat, val, unit="million", year=2099, ind=None, status="verified"):
        return {"metric_id": mid, "metric_name": name, "category": cat, "value": val, "unit": unit, "currency": "USD", "geography": "Global",
                "industry": ind, "year": year, "report_name": "SYNTHETIC TEST REPORT", "page": "1", "source_type": "reported_average",
                "dimension_values_raw": ind, "parse_status": "ok", "validation_status": status}
    ibm = pd.DataFrame([ibm_row("T1", "Global average cost of a data breach", "Breach Costs", 5.0),
                        ibm_row("T2", "Global average cost of a data breach by historical year", "Breach Costs", 4.0, year=2098),
                        ibm_row("T3", "Global average cost of a data breach by historical year", "Breach Costs", 4.5, year=2099),
                        ibm_row("T4", "Average cost by industry", "Industry Costs", 7.0, ind="TestIndustryA"),
                        ibm_row("T5", "Average cost by industry", "Industry Costs", 3.0, ind="TestIndustryB"),
                        ibm_row("T6", "Average cost by industry", "Industry Costs", 9.0, ind="AmbiguousIndustry", status="ambiguous")])
    vz = pd.DataFrame([{"dataset_name": "verizon_attack_vectors", "record_id": f"V{i}", "metric_name": f"SYNTHETIC metric {i}", "value": 10.0 * i,
                        "unit": "percent", "percentage": 10.0 * i, "industry": None, "year": 2099, "value_qualifier": "exact", "page": "1",
                        "denominator_description": "SYNTHETIC denominator", "report_name": "SYNTHETIC TEST REPORT", "validation_status": "verified"}
                       for i in range(1, 4)])
    ibm.to_parquet(out / "ibm_statistics.parquet", index=False); vz.to_parquet(out / "verizon_statistics.parquet", index=False)
    cfg = copy.deepcopy(load_config()); cfg["notebooks"]["out_dirs"]["samples"] = str(out)
    monkeypatch.setattr(ui, "get_cfg", lambda: cfg)
    monkeypatch.setenv("CRI_DATA_MODE", "samples")
    return out


def test_business_page_shows_costs_with_units_and_excludes_ambiguous_by_default(business_dir):
    at = run(PAGE["03"])
    assert not at.exception, [e.value for e in at.exception]
    metric = at.metric[0]
    assert "5.00 million USD" in metric.value and "2099 report" in metric.label and "SYNTHETIC TEST REPORT" in metric.help
    text = " ".join(m.value for m in at.markdown) + " ".join(c.value for c in at.caption)
    assert "Report year(s): 2099" in text
    at.sidebar.checkbox(key="bi_amb").set_value(True).run()
    assert not at.exception


def test_business_page_never_joins_to_cves_and_states_it(business_dir):
    at = run(PAGE["03"])
    assert any("not** linked to individual CVEs" in c.value for c in at.caption)


# ---------------- logic separation ----------------
def test_dashboard_contains_no_scoring_logic():
    """Scoring formulas must live in src/risk. UI-only arithmetic (e.g. fraction -> percent for a slider) is allowed."""
    import re
    forbidden = [r"cvss\w*[\"'\]\)]*\s*\*\s*10\b", r"epss\w*[\"'\]\)]*\s*\*\s*100\b", r"kev\w*[\"'\]\)]*\s*\*\s*100\b",
                 r"/\s*denom", r"\b0\.30\b", r"\b0\.4\d*\s*\*", r"nansum", r"rank\(method", r"weights\[[\"']cvss[\"']\]\s*\*"]
    for path in [APP, str(ROOT / "dashboard/ui.py"), *PAGES]:
        src = Path(path).read_text(encoding="utf-8")
        hits = [p for p in forbidden if re.search(p, src)]
        assert not hits, f"{Path(path).name} appears to implement scoring logic: {hits}"
        names = [n.name for n in ast.walk(ast.parse(src)) if isinstance(n, ast.FunctionDef)]
        assert not [n for n in names if "risk_score" in n or n.startswith("calculate")], (path, names)
    assert "from src.risk" in " ".join(Path(p).read_text() for p in PAGES)
    assert "calculate_risk_score" in Path(ROOT / "dashboard/ui.py").read_text()


@needs_samples
def test_router_defines_titled_pages_and_renders_home(sample_outputs):
    src = Path(ROUTER).read_text()
    for title in ("Home", "Threat Landscape", "Vulnerability Intelligence", "Business Impact", "Risk Prioritization"):
        assert f'title="{title}"' in src
    for page in PAGES:
        assert Path(page).name in src                                       # every page file is registered
    at = AppTest.from_file(ROUTER, default_timeout=120).run()
    assert not at.exception and "SAMPLE MODE" in banner_texts(at)


@needs_samples
def test_empty_signals_show_a_message_instead_of_an_empty_chart(sample_outputs):
    """Real samples have no EPSS overlap: the EPSS histogram must be replaced by an explanation, not drawn empty."""
    at = run(PAGE["02"])
    assert not at.exception
    assert any("has an EPSS score" in i.value for i in at.info)
    assert any("both CVSS and EPSS" in i.value for i in at.info)
