"""Processing tests. ALL DATA IS SYNTHETIC AND FOR TESTING ONLY (CVE-2099-* identifiers)."""
import json

import numpy as np
import pandas as pd
import pytest

from src.common import ValidationError, atomic_write_json, load_config
from src.ingestion import kev as kev_ingest
from src.ingestion import nvd as nvd_ingest
from src.processing import cleaning as cl
from src.processing import integration as integ
from tests.synthetic import epss_gz, kev_payload, nvd_item


def nvd_df(*items):
    return nvd_ingest.parse_nvd_items(list(items))


# ---------- cleaning ----------
def test_cve_ids_are_normalized_and_invalid_become_na():
    out = cl.normalize_cve_ids(pd.Series([" cve-2099-0001 ", "CVE-2099-12345", "CVE-99-1", "bogus", None]))
    assert out.tolist()[:2] == ["CVE-2099-0001", "CVE-2099-12345"]
    assert out.iloc[2:].isna().all()


def test_dates_parsed_as_utc_and_failures_become_nat():
    out = cl.parse_datetime_utc(pd.Series(["2099-01-01T10:30:00.000", "2099-01-02", "not a date"]))
    assert str(out.dt.tz) == "UTC" and out.iloc[0].hour == 10 and out.iloc[1].day == 2
    assert pd.isna(out.iloc[2])


def test_coerce_range_sets_invalid_to_nan_not_zero_or_clipped():
    out = cl.coerce_range(pd.Series([5.0, 11.0, -1.0, "abc", None]), 0, 10, "x")
    assert out.iloc[0] == 5.0 and out.iloc[1:].isna().all()


def test_deduplicate_keeps_most_recently_modified():
    df = pd.DataFrame({"cve_id": ["A", "A", "B"],
                       "last_modified": pd.to_datetime(["2099-01-02", "2099-01-05", "2099-01-01"], utc=True),
                       "v": [1, 2, 3]})
    out, removed = cl.deduplicate(df, "cve_id", "last_modified", "t")
    assert removed == 1 and out.set_index("cve_id").loc["A", "v"] == 2


def test_primary_cvss_prefers_v31_then_v30_and_never_uses_v40():
    df = pd.DataFrame({"cvss_v31_score": [9.0, np.nan, np.nan, np.nan],
                       "cvss_v30_score": [5.0, 6.0, np.nan, np.nan],
                       "cvss_v40_score": [1.0, 2.0, 8.0, np.nan]})
    out = cl.select_primary_cvss(df)
    assert out["cvss"].tolist()[:2] == [9.0, 6.0] and out["cvss"].iloc[2:].isna().all()
    assert out["cvss_version"].tolist()[:2] == ["3.1", "3.0"] and out["cvss_version"].iloc[2:].isna().all()


def test_clean_nvd_end_to_end_report():
    df = nvd_df(nvd_item("cve-2099-0001", v31=9.8), nvd_item("CVE-2099-0001", v31=9.8),
                nvd_item("CVE-2099-0002", v31=None), nvd_item("CVE-2099-0003", v31=15.0))
    out, rep = cl.clean_nvd(df)
    assert rep["duplicates_removed"] == 1 and out["cve_id"].is_unique and len(out) == 3
    assert rep["rows_without_primary_cvss"] == 2  # missing metrics + invalid 15.0
    assert out.set_index("cve_id").loc["CVE-2099-0001", "cvss"] == 9.8
    assert str(out["published"].dt.tz) == "UTC"


def test_clean_nvd_requires_columns():
    with pytest.raises(ValidationError, match="missing required columns"):
        cl.clean_nvd(pd.DataFrame({"cve_id": ["CVE-2099-0001"]}))


def test_clean_kev_and_epss():
    kev, rep = cl.clean_kev(kev_ingest.parse_kev(kev_payload(2)))
    assert len(kev) == 2 and pd.api.types.is_datetime64_any_dtype(kev["kev_date_added"]) and rep["duplicates_removed"] == 0
    e = pd.DataFrame({"cve_id": ["cve-2099-0001", "CVE-2099-0001", "bad"],
                      "epss": [0.1, 0.4, 0.2], "epss_percentile": [0.2, 0.9, 0.3]})
    out, rep = cl.clean_epss(e)
    assert len(out) == 1 and out.loc[0, "epss"] == 0.4 and rep["invalid_cve_ids_dropped"] == 1


# ---------- integration ----------
@pytest.fixture
def cleaned():
    nvd, _ = cl.clean_nvd(nvd_df(nvd_item("CVE-2099-0001", 9.8), nvd_item("CVE-2099-0002", 5.0),
                                 nvd_item("CVE-2099-0003", None)))
    kev, _ = cl.clean_kev(kev_ingest.parse_kev(kev_payload(1)))          # lists only CVE-2099-0001
    kev_out_of_window = kev_payload(1); kev_out_of_window["vulnerabilities"][0]["cveID"] = "CVE-2099-0999"
    epss = pd.DataFrame({"cve_id": ["CVE-2099-0001", "CVE-2099-0002"], "epss": [0.9, 0.01],
                         "epss_percentile": [0.99, 0.2]})
    return nvd, kev, epss


def test_integration_with_kev_marks_absent_as_false(cleaned):
    nvd, kev, epss = cleaned
    df = integ.integrate(nvd, kev, epss, "2099-01-01T00:00:00Z").set_index("cve_id")
    integ.validate_integrated(df.reset_index())
    assert str(df["is_kev"].dtype) == "boolean"
    assert df["is_kev"].tolist() == [True, False, False]
    assert len(df) == 3 and df.loc["CVE-2099-0001", "kev_vendor_project"] == "Acme"
    assert (df["epss_snapshot_date"] == "2099-01-01").all()


def test_missing_epss_is_nan_not_zero(cleaned):
    nvd, kev, epss = cleaned
    df = integ.integrate(nvd, kev, epss).set_index("cve_id")
    assert np.isnan(df.loc["CVE-2099-0003", "epss"])
    assert np.isnan(df.loc["CVE-2099-0003", "cvss"])


def test_unavailable_kev_yields_na_not_false(cleaned):
    nvd, _, epss = cleaned
    df = integ.integrate(nvd, None, epss)
    assert df["is_kev"].isna().all() and str(df["is_kev"].dtype) == "boolean"


def test_unavailable_epss_yields_nan(cleaned):
    nvd, kev, _ = cleaned
    df = integ.integrate(nvd, kev, None)
    assert df["epss"].isna().all() and df["epss_snapshot_date"].isna().all()


def test_integration_preserves_nvd_universe_and_order(cleaned):
    nvd, kev, epss = cleaned
    extra = pd.concat([epss, pd.DataFrame({"cve_id": ["CVE-2099-7777"], "epss": [0.5], "epss_percentile": [0.5]})])
    df = integ.integrate(nvd, kev, extra)
    assert df["cve_id"].tolist() == sorted(nvd["cve_id"]) and "CVE-2099-7777" not in set(df["cve_id"])


def test_validate_integrated_rejects_bad_data(cleaned):
    nvd, kev, epss = cleaned
    good = integ.integrate(nvd, kev, epss)
    with pytest.raises(ValidationError, match="unique"):
        integ.validate_integrated(pd.concat([good, good]))
    bad = good.copy(); bad.loc[0, "epss"] = 1.5
    with pytest.raises(ValidationError, match="epss"):
        integ.validate_integrated(bad)
    bad = good.copy(); bad["is_kev"] = bad["is_kev"].fillna(False).astype(bool)
    with pytest.raises(ValidationError, match="nullable boolean"):
        integ.validate_integrated(bad)
    with pytest.raises(ValidationError, match="missing columns"):
        integ.validate_integrated(good.drop(columns=["epss"]))


# ---------- raw loading and full build ----------
def test_latest_file_picks_newest_and_errors_helpfully(tmp_path):
    with pytest.raises(FileNotFoundError, match="ingestion"):
        integ.latest_file(tmp_path, "nvd_*.json")
    for slug in ("20990101T000000Z", "20990301T000000Z", "20990201T000000Z"):
        (tmp_path / f"nvd_{slug}.json").write_text("{}")
    assert integ.latest_file(tmp_path, "nvd_*.json").name == "nvd_20990301T000000Z.json"


@pytest.fixture
def raw_cfg(tmp_path):
    cfg = load_config()
    for k, sub in (("raw_nvd", "nvd"), ("raw_kev", "kev"), ("raw_epss", "epss"),
                   ("raw_business", "biz"), ("processed", "proc")):
        (tmp_path / sub).mkdir()
        cfg["paths"][k] = str(tmp_path / sub)
    return cfg, tmp_path


def write_synthetic_raw(root, with_kev=True, with_epss=True):
    items = [nvd_item("CVE-2099-0001", 9.8), nvd_item("CVE-2099-0002", 5.0), nvd_item("CVE-2099-0003", None)]
    atomic_write_json(root / "nvd" / "nvd_20990101T000000Z.json",
                      {"metadata": {"retrieved_at": "2099-01-01T00:00:00+00:00"}, "vulnerabilities": items})
    if with_kev:
        (root / "kev" / "kev_20990101T000000Z.json").write_text(json.dumps(kev_payload(1)))
        atomic_write_json(root / "kev" / "kev_20990101T000000Z.meta.json", {"retrieved_at": "2099-01-01T00:00:00+00:00"})
    if with_epss:
        (root / "epss" / "epss_20990101T000000Z.csv.gz").write_bytes(
            epss_gz(["CVE-2099-0001,0.9,0.99", "CVE-2099-0002,0.01,0.2"]))
        atomic_write_json(root / "epss" / "epss_20990101T000000Z.meta.json",
                          {"retrieved_at": "2099-01-01T00:00:00+00:00", "snapshot_score_date": "2099-01-01T00:00:00Z"})
    from src.ingestion.business_impact import ensure_templates
    ensure_templates(root / "biz")


def test_full_build_writes_parquet_with_correct_dtypes_and_metadata(raw_cfg):
    cfg, root = raw_cfg
    write_synthetic_raw(root)
    df = integ.build_vulnerability_dataset(cfg)
    back = pd.read_parquet(root / "proc" / "vulnerabilities.parquet")
    assert len(back) == len(df) == 3 and str(back["is_kev"].dtype) == "boolean"
    assert back["is_kev"].tolist() == [True, False, False]
    for col in ["cve_id", "cvss", "cvss_version", "epss", "epss_percentile", "is_kev", "published"]:
        assert col in back.columns
    meta = json.loads((root / "proc" / "dataset_metadata.json").read_text())
    assert meta["coverage"]["cves_in_kev"] == 1 and meta["coverage"]["cves_missing_epss"] == 1
    assert meta["sources"]["epss"]["snapshot_score_date"] == "2099-01-01T00:00:00Z"
    assert (root / "proc" / "business_impact.csv").exists()


def test_build_without_kev_marks_unknown(raw_cfg):
    cfg, root = raw_cfg
    write_synthetic_raw(root, with_kev=False)
    df = integ.build_vulnerability_dataset(cfg)
    assert df["is_kev"].isna().all()


def test_build_without_nvd_fails_and_writes_nothing(raw_cfg):
    cfg, root = raw_cfg
    with pytest.raises(FileNotFoundError):
        integ.build_vulnerability_dataset(cfg)
    assert list((root / "proc").iterdir()) == []


def test_primary_cvss_records_source_type_when_available():
    df = pd.DataFrame({"cvss_v31_score": [9.0, np.nan], "cvss_v30_score": [5.0, 6.0],
                       "cvss_v31_source_type": ["Secondary", None], "cvss_v30_source_type": ["Primary", "Primary"],
                       "cvss_v40_score": [np.nan, np.nan]})
    out = cl.select_primary_cvss(df)
    assert out["cvss_source_type"].tolist() == ["Secondary", "Primary"]
    assert cl.select_primary_cvss(df.drop(columns=["cvss_v31_source_type", "cvss_v30_source_type"]))["cvss_source_type"].isna().all()
