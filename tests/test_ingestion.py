"""Ingestion tests.

ALL DATA IN THIS FILE IS SYNTHETIC AND FOR TESTING ONLY. It must never be mixed with research
datasets and does not represent real vulnerabilities, scores or business statistics.
"""
import gzip
import json
from datetime import datetime, timedelta, timezone

import numpy as np
import pandas as pd
import pytest
import requests

from src.common import IngestionError, ValidationError, atomic_write_json, http_get, load_config
from src.ingestion import business_impact as bi
from src.ingestion import epss, kev, nvd
from tests.synthetic import FakeResponse, FakeSession, epss_gz, kev_payload, nvd_item, page

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


@pytest.fixture
def cfg(tmp_path):
    c = load_config()
    c["sources"]["nvd"].update({"lookback_days": 200, "api_key_env_var": "NVD_TEST_KEY_UNSET"})
    return c


# ---------- http_get ----------
def test_http_get_retries_429_then_succeeds():
    sleeps = []
    s = FakeSession([FakeResponse(429, headers={"Retry-After": "3"}), FakeResponse(200, {"ok": 1})])
    r = http_get("u", session=s, max_retries=3, sleep=sleeps.append)
    assert r.status_code == 200 and len(s.calls) == 2 and sleeps == [3.0]


def test_http_get_retries_connection_error():
    s = FakeSession([requests.ConnectionError("boom"), FakeResponse(200, {})])
    assert http_get("u", session=s, sleep=lambda _: None).status_code == 200


def test_http_get_exhausts_retries_with_clear_error():
    s = FakeSession([FakeResponse(503)] * 3)
    with pytest.raises(IngestionError, match="Giving up.*HTTP 503"):
        http_get("u", session=s, max_retries=2, sleep=lambda _: None)
    assert len(s.calls) == 3


def test_http_get_non_retryable_fails_fast():
    s = FakeSession([FakeResponse(404)])
    with pytest.raises(IngestionError, match="404"):
        http_get("u", session=s, sleep=lambda _: None)
    assert len(s.calls) == 1


# ---------- atomic writes / failure safety ----------
def test_atomic_write_failure_keeps_existing_file(tmp_path):
    target = tmp_path / "f.json"
    atomic_write_json(target, {"v": 1})
    with pytest.raises(TypeError):
        atomic_write_json(target, {"v": object()})
    assert json.loads(target.read_text()) == {"v": 1}
    assert [p.name for p in tmp_path.iterdir()] == ["f.json"]  # no temp leftovers


# ---------- NVD ----------
def test_date_windows_respect_max_days():
    w = nvd.date_windows(NOW - timedelta(days=250), NOW, 120)
    assert len(w) == 3 and all((b - a).days <= 120 for a, b in w) and w[-1][1] == NOW
    with pytest.raises(ValueError):
        nvd.date_windows(NOW, NOW)


def test_validate_page_rejects_bad_payloads():
    for bad in ([], {"vulnerabilities": []}, {"totalResults": 1, "vulnerabilities": "x"},
                {"totalResults": 1, "vulnerabilities": [{"cve": {}}]}):
        with pytest.raises(ValidationError):
            nvd.validate_page(bad)


def test_parse_cve_keeps_versions_separate_and_normalizes_id():
    row = nvd.parse_cve(nvd_item(v31=9.8, v30=7.0, v40=8.0))
    assert row["cve_id"] == "CVE-2099-0001"
    assert (row["cvss_v31_score"], row["cvss_v30_score"], row["cvss_v40_score"]) == (9.8, 7.0, 8.0)
    assert row["cvss_metrics_version"] == "3.1" and row["attack_vector"] == "NETWORK"
    assert row["description"] == "synthetic description"
    assert row["cwe"] == "CWE-20;CWE-79"
    assert row["vendors"] == "acme" and row["products"] == "widget"  # non-vulnerable CPE ignored


def test_parse_cve_v30_fallback_and_missing_metrics():
    r30 = nvd.parse_cve(nvd_item(v31=None, v30=6.0))
    assert r30["cvss_metrics_version"] == "3.0" and np.isnan(r30["cvss_v31_score"])
    none = nvd.parse_cve(nvd_item(v31=None))
    assert none["cvss_metrics_version"] is None and np.isnan(none["cvss_v30_score"])


def test_parse_empty_returns_expected_schema():
    df = nvd.parse_nvd_items([])
    assert df.empty and list(df.columns) == nvd.COLUMNS


def test_fetch_window_follows_pagination():
    s = FakeSession([FakeResponse(200, page([nvd_item("CVE-2099-0001"), nvd_item("CVE-2099-0002")], 3)),
                     FakeResponse(200, page([nvd_item("CVE-2099-0003")], 3))])
    items = nvd.fetch_window(NOW - timedelta(days=5), NOW, base_url="u", api_key="k",
                             results_per_page=2, session=s, sleep=lambda _: None)
    assert len(items) == 3
    assert [c["params"]["startIndex"] for c in s.calls] == [0, 2]
    assert s.calls[0]["headers"] == {"apiKey": "k"}


def test_fetch_window_guards_against_empty_page_loop():
    s = FakeSession([FakeResponse(200, page([], 5))])
    with pytest.raises(ValidationError, match="empty page"):
        nvd.fetch_window(NOW - timedelta(days=5), NOW, base_url="u", api_key=None, session=s,
                         sleep=lambda _: None)


def test_fetch_window_invalid_json_message():
    s = FakeSession([FakeResponse(200, None, content=b"<html>not json")])
    with pytest.raises(ValidationError, match="invalid JSON"):
        nvd.fetch_window(NOW - timedelta(days=1), NOW, base_url="u", api_key=None, session=s,
                         sleep=lambda _: None)


def test_fetch_nvd_dedupes_across_windows_and_records_metadata(cfg):
    dup = nvd_item("CVE-2099-0001")
    s = FakeSession([FakeResponse(200, page([dup], 1)),
                     FakeResponse(200, page([dup, nvd_item("CVE-2099-0002")], 2))])
    items, meta = nvd.fetch_nvd(cfg, now=NOW, session=s, sleep=lambda _: None)
    assert len(items) == 2 and meta["n_windows"] == 2 and meta["authenticated"] is False


def test_empty_nvd_snapshot_not_written(tmp_path):
    meta = {"retrieved_at": NOW.isoformat()}
    with pytest.raises(ValidationError, match="empty snapshot"):
        nvd.save_raw([], meta, tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_network_failure_leaves_raw_directory_untouched(cfg, tmp_path):
    s = FakeSession([requests.ConnectionError("down")] * 20)
    with pytest.raises(IngestionError):
        items, meta = nvd.fetch_nvd(cfg, now=NOW, session=s, sleep=lambda _: None)
        nvd.save_raw(items, meta, tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_nvd_save_raw_roundtrip(tmp_path):
    meta = {"retrieved_at": NOW.isoformat()}
    p = nvd.save_raw([nvd_item()], meta, tmp_path)
    saved = json.loads(p.read_text())
    assert saved["metadata"] == meta and len(saved["vulnerabilities"]) == 1


# ---------- KEV ----------
def test_kev_validation_and_parse():
    df = kev.parse_kev(kev_payload(3))
    assert len(df) == 3 and list(df.columns) == kev.COLUMNS and df.loc[0, "kev_cwes"] == "CWE-79"


@pytest.mark.parametrize("bad", [[], {"vulnerabilities": "x"}, {"vulnerabilities": []},
                                 {"vulnerabilities": [{"cveID": "CVE-2099-0001"}]},
                                 {"vulnerabilities": [{"cveID": "bogus", "vendorProject": "a",
                                                       "product": "b", "dateAdded": "2099-01-01"}]}])
def test_kev_rejects_invalid(bad):
    with pytest.raises(ValidationError):
        kev.validate_kev_payload(bad)


def test_kev_download_and_save(cfg, tmp_path):
    raw = json.dumps(kev_payload()).encode()
    raw_bytes, meta = kev.download_kev(cfg, session=FakeSession([FakeResponse(200, content=raw)]))
    path = kev.save_raw(raw_bytes, meta, tmp_path)
    assert path.read_bytes() == raw and meta["n_records"] == 2 and len(meta["sha256"]) == 64
    assert len(list(tmp_path.glob("kev_*.meta.json"))) == 1


def test_kev_invalid_json_clear_error(cfg):
    with pytest.raises(ValidationError, match="invalid JSON"):
        kev.download_kev(cfg, session=FakeSession([FakeResponse(200, content=b"nope")]))


# ---------- EPSS ----------
def test_epss_parse_with_header_metadata():
    df, meta = epss.parse_epss_bytes(epss_gz(["cve-2099-0001,0.5,0.9", "CVE-2099-0002,0.01,0.1"]))
    assert list(df.columns) == epss.COLUMNS and df["cve_id"].tolist() == ["CVE-2099-0001", "CVE-2099-0002"]
    assert meta == {"score_date": "2099-01-01T00:00:00Z", "model_version": "vTEST"}


def test_epss_without_comment_line_has_unknown_date():
    _, meta = epss.parse_epss_bytes(epss_gz(["CVE-2099-0001,0.5,0.9"], comment=None))
    assert meta["score_date"] is None


@pytest.mark.parametrize("payload", [
    gzip.compress(b"not,a,valid"), b"not gzip at all",
    epss_gz([]), epss_gz(["CVE-2099-0001,1.5,0.9"]), epss_gz(["CVE-2099-0001,abc,0.9"]),
    epss_gz(["a,b"], header="foo,bar"),
])
def test_epss_rejects_invalid(payload):
    with pytest.raises(ValidationError):
        epss.parse_epss_bytes(payload)


def test_epss_download_preserves_original_bytes(cfg, tmp_path):
    raw = epss_gz(["CVE-2099-0001,0.5,0.9"])
    b, meta = epss.download_epss(cfg, session=FakeSession([FakeResponse(200, content=raw)]))
    p = epss.save_raw(b, meta, tmp_path)
    assert p.read_bytes() == raw and meta["snapshot_score_date"] == "2099-01-01T00:00:00Z"


# ---------- business impact ----------
def good_row(**kw):
    row = dict(year=2099, industry="TEST", metric="average breach cost", value=1.0, unit="million",
               currency="USD", source="IBM Cost of a Data Breach", source_url="https://example.test",
               source_reference="p.1 (SYNTHETIC TEST ROW)", notes="")
    row.update(kw)
    return row


def test_templates_created_and_never_overwritten(tmp_path):
    assert len(bi.ensure_templates(tmp_path)) == 2
    (tmp_path / "business_impact.csv").write_text("sentinel")
    assert bi.ensure_templates(tmp_path) == []
    assert (tmp_path / "business_impact.csv").read_text() == "sentinel"


def test_empty_template_is_accepted(tmp_path):
    bi.ensure_templates(tmp_path)
    assert bi.load_business_impact(tmp_path / "business_impact.csv").empty


def test_valid_business_rows_pass():
    assert len(bi.validate_business_impact(pd.DataFrame([good_row()]))) == 1


@pytest.mark.parametrize("bad", [good_row(source="Made Up Report"), good_row(currency=None),
                                 good_row(value="n/a"), good_row(source_reference=" "),
                                 good_row(year=1850)])
def test_invalid_business_rows_rejected(bad):
    with pytest.raises(ValidationError):
        bi.validate_business_impact(pd.DataFrame([bad]))


def test_duplicate_business_rows_rejected():
    with pytest.raises(ValidationError, match="Duplicate"):
        bi.validate_business_impact(pd.DataFrame([good_row(), good_row()]))


# ---------------- real-schema behaviours (synthetic fixtures; see tests/synthetic.py) ----------------
def test_vendor_product_falls_back_to_cna_affected_when_no_cpe():
    item = nvd_item("CVE-2099-0100")
    item["cve"]["configurations"] = None
    item["cve"]["affected"] = [{"source": "x", "affectedData": [
        {"vendor": "Acme", "product": "Widget", "defaultStatus": "affected"},
        {"vendor": "Other", "product": "Gadget", "defaultStatus": "unaffected"},                      # excluded
        {"vendor": "Third", "product": "Thing", "defaultStatus": "unaffected",
         "versions": [{"status": "affected", "version": "1"}]}]}]                                         # included
    row = nvd.parse_cve(item)
    assert row["vendors"] == "acme;third" and row["products"] == "thing;widget" and row["vendor_product_source"] == "cna_affected"
    assert nvd.parse_cve(nvd_item("CVE-2099-0101"))["vendor_product_source"] == "cpe"


def test_cvss_source_type_recorded_and_primary_preferred():
    item = nvd_item("CVE-2099-0102", v31=None)
    item["cve"]["metrics"]["cvssMetricV31"] = [
        {"type": "Secondary", "source": "cna", "cvssData": {"baseScore": 9.0}},
        {"type": "Primary", "source": "nvd@nist.gov", "cvssData": {"baseScore": 5.0}}]
    row = nvd.parse_cve(item)
    assert row["cvss_v31_score"] == 5.0 and row["cvss_v31_source_type"] == "Primary"
    only_secondary = nvd_item("CVE-2099-0103", v31=None)
    only_secondary["cve"]["metrics"]["cvssMetricV31"] = [{"type": "Secondary", "cvssData": {"baseScore": 7.0}}]
    assert nvd.parse_cve(only_secondary)["cvss_v31_source_type"] == "Secondary"


def test_load_nvd_file_supports_wrapper_jsonl_list_and_rejects_bad(tmp_path):
    items = [nvd_item("CVE-2099-0200"), nvd_item("CVE-2099-0201")]
    wrapper = tmp_path / "w.json"; wrapper.write_text(json.dumps({"source": "x", "extraction_date": "2099", "vulnerabilities": items}))
    got, meta = nvd.load_nvd_file(wrapper)
    assert len(got) == 2 and meta["extraction_date"] == "2099" and meta["file"] == "w.json"
    jl = tmp_path / "j.jsonl"; jl.write_text("\n".join(json.dumps(i) for i in items) + "\n")
    assert len(nvd.load_nvd_file(jl)[0]) == 2
    bare = tmp_path / "b.json"; bare.write_text(json.dumps(items)); assert len(nvd.load_nvd_file(bare)[0]) == 2
    snap = tmp_path / "s.json"; snap.write_text(json.dumps({"metadata": {"retrieved_at": "t"}, "vulnerabilities": items}))
    assert nvd.load_nvd_file(snap)[1]["retrieved_at"] == "t"
    for name, text in {"bad.json": "{not json", "obj.json": json.dumps({"a": 1}), "nocve.jsonl": json.dumps({"x": 1})}.items():
        (tmp_path / name).write_text(text)
        with pytest.raises(ValidationError):
            nvd.load_nvd_file(tmp_path / name)
    with pytest.raises(FileNotFoundError):
        nvd.load_nvd_file(tmp_path / "missing.json")


def test_epss_accepts_plain_csv_and_gzip():
    rows = ["CVE-2099-0001,0.5,0.9"]
    plain = "\n".join(["#model_version:vT,score_date:2099-01-01T00:00:00Z", "cve,epss,percentile", *rows]).encode()
    df_plain, m1 = epss.parse_epss_bytes(plain)
    df_gz, m2 = epss.parse_epss_bytes(epss_gz(rows))
    pd.testing.assert_frame_equal(df_plain, df_gz) and m1 == m2
    assert m1["score_date"] == "2099-01-01T00:00:00Z"
