"""Business loader tests. Rows are SYNTHETIC (test-only) and mimic the irregular structures found in the real IBM CSV.
One optional test uses the user's real sample files when present (skipped otherwise)."""
import csv
import io
import json
import re
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from src.common import ValidationError
from src.processing import business as biz

H = biz.IBM_COLUMNS


def line(fields, path):
    with Path(path).open("a", encoding="utf-8", newline="") as fh:
        csv.writer(fh).writerow(fields)


def base_row(mid="M900", **kw):
    r = {c: "" for c in H}
    r.update(metric_id=mid, metric_name="SYNTHETIC metric", category="Test", value="1.5", unit="million", currency="USD",
            geography="Global", year="2099", report_name="SYNTHETIC report", page="3;4", source_type="reported_average",
            methodology_notes="TEST ONLY")
    r.update(kw)
    return [r[c] for c in H]


@pytest.fixture
def ibm_file(tmp_path):
    p = tmp_path / "ibm.csv"
    p.write_text(",".join(H) + "\n", encoding="utf-8")
    return p


def with_extra_empty(row, at):
    """Insert one extra EMPTY field inside the optional block (positions 7..13) - the real-file defect."""
    return row[:at] + [""] + row[at:]


def test_clean_rows_are_ok(ibm_file):
    line(base_row("M901", incident_type="Phishing"), ibm_file)
    df, q, rep = biz.read_ibm_statistics(ibm_file)
    assert rep["by_status"] == {"ok": 1} and len(q) == 0
    r = df.iloc[0]
    assert r["incident_type"] == "Phishing" and r["value"] == 1.5 and r["year"] == 2099 and r["page"] == "3;4"
    assert pd.isna(r["industry"]) and r["dimension_values_raw"] == "Phishing"


def test_extra_empty_field_with_no_labels_is_repaired_uniquely(ibm_file):
    line(with_extra_empty(base_row("M902"), 9), ibm_file)
    df, q, _ = biz.read_ibm_statistics(ibm_file)
    assert df.loc[0, "parse_status"] == "repaired" and df.loc[0, "n_fields_raw"] == 19
    assert df.loc[0, "year"] == 2099 and df.loc[0, "methodology_notes"] == "TEST ONLY"      # tail intact


def test_extra_empty_after_industry_resolves_industry(ibm_file):
    line(with_extra_empty(base_row("M903", industry="Healthcare"), 10), ibm_file)
    df, _, _ = biz.read_ibm_statistics(ibm_file)
    assert df.loc[0, "parse_status"] == "repaired" and df.loc[0, "industry"] == "Healthcare"


def test_ambiguous_alignment_is_not_guessed(ibm_file):
    # one populated label with empties on both sides: could be technology_context OR comparison_group
    line(with_extra_empty(base_row("M904", technology_context="On premises"), 8), ibm_file)
    df, _, rep = biz.read_ibm_statistics(ibm_file)
    r = df.iloc[0]
    assert r["parse_status"] == "ambiguous_middle" and rep["by_status"]["ambiguous_middle"] == 1
    assert r["dimension_values_raw"] == "On premises"
    assert pd.isna(r["technology_context"]) and pd.isna(r["comparison_group"])        # not assigned to any column
    assert r["value"] == 1.5 and r["year"] == 2099                                    # anchored fields still reliable


def test_short_row_with_empty_middle_is_repaired(ibm_file):
    short = base_row("M905")
    del short[9:11]                                    # two optional empty fields missing
    line(short, ibm_file)
    df, _, _ = biz.read_ibm_statistics(ibm_file)
    assert len(short) == 16 and df.loc[0, "parse_status"] == "repaired" and df.loc[0, "year"] == 2099


@pytest.mark.parametrize("mutate,reason", [
    (lambda r: r.__setitem__(13, "20x9"), "year"), (lambda r: r.__setitem__(3, "n/a"), "value"),
    (lambda r: r.__setitem__(0, "X1"), "metric_id"), (lambda r: r.__setitem__(4, ""), "unit")])
def test_anchor_violations_go_to_quarantine(ibm_file, mutate, reason):
    row = base_row("M906"); mutate(row); line(row, ibm_file)
    df, q, rep = biz.read_ibm_statistics(ibm_file)
    assert df.empty and len(q) == 1 and reason in q.loc[0, "reason"] and rep["quarantined"] == 1


def test_too_few_fields_quarantined_and_blank_lines_ignored(ibm_file):
    line(["M907", "x", "y"], ibm_file); line([""] * 18, ibm_file)
    df, q, _ = biz.read_ibm_statistics(ibm_file)
    assert df.empty and len(q) == 1 and "only 3 fields" in q.loc[0, "reason"]


def test_header_mismatch_and_missing_file(tmp_path):
    p = tmp_path / "bad.csv"; p.write_text("a,b,c\n1,2,3\n")
    with pytest.raises(ValidationError, match="header mismatch"):
        biz.read_ibm_statistics(p)
    with pytest.raises(FileNotFoundError):
        biz.read_ibm_statistics(tmp_path / "nope.csv")


def test_duplicate_metric_ids_removed_and_counted(ibm_file):
    line(base_row("M908"), ibm_file); line(base_row("M908", value="9"), ibm_file)
    df, _, rep = biz.read_ibm_statistics(ibm_file)
    assert len(df) == 1 and rep["duplicates_removed"] == 1 and df.loc[0, "value"] == 1.5


def test_realign_never_changes_anchored_head_and_tail():
    fields = with_extra_empty(base_row("M909", industry="Energy"), 12)
    aligned, status, _ = biz.realign_ibm_row(fields)
    assert aligned[:7] == fields[:7] and aligned[-5:] == fields[-5:] and len(aligned) == 18 and status == "repaired"


# ---------------- validation join ----------------
def test_attach_validation_marks_unmatched_as_not_validated_never_verified():
    data = pd.DataFrame({"metric_id": ["M1", "M2"], "v": [1, 2]})
    val = pd.DataFrame({"metric_id": ["M1"], "validation_status": ["ambiguous"], "validation_notes": ["n"]})
    out = biz.attach_validation(data, val, ["metric_id"])
    assert out["validation_status"].tolist() == ["ambiguous", biz.NOT_VALIDATED]
    with pytest.raises(ValidationError):
        biz.attach_validation(data, val.drop(columns="validation_status"), ["metric_id"])
    with pytest.raises(ValidationError):
        biz.attach_validation(data, val, ["nope"])


# ---------------- Verizon ----------------
def vz_frame(rid, **kw):
    r = {c: np.nan for c in biz.VERIZON_COLUMNS}
    r.update({"record_id": rid, "metric_name": "SYNTHETIC", "value": 10.0, "unit": "percent", "percentage": 10.0,
              "year": 2099, **kw})
    return r


def test_verizon_tables_combined_flags_and_duplicates(tmp_path):
    pd.DataFrame([vz_frame("A1"), vz_frame("A1"), vz_frame("A2", percentage=140.0)]).to_csv(tmp_path / "verizon_attack_vectors.sample.csv", index=False)
    pd.DataFrame([vz_frame("B1")]).to_csv(tmp_path / "verizon_threat_actors.sample.csv", index=False)
    pd.DataFrame([{"record_id": "A1", "validation_status": "verified"}]).to_csv(tmp_path / "verizon_extraction_validation.sample.csv", index=False)
    df, rep = biz.read_verizon_tables(tmp_path, "verizon_*.sample.csv")
    assert len(df) == 3 and rep["duplicates_removed"] == 1                      # validation file excluded
    assert set(df["dataset_name"]) == {"verizon_attack_vectors", "verizon_threat_actors"}
    assert df.set_index("record_id").loc["A2", "pct_over_100"] and df["percentage"].max() == 140.0   # flagged, not altered


def test_verizon_missing_columns_and_no_files(tmp_path):
    with pytest.raises(FileNotFoundError):
        biz.read_verizon_tables(tmp_path)
    pd.DataFrame({"record_id": ["A"]}).to_csv(tmp_path / "verizon_x.csv", index=False)
    with pytest.raises(ValidationError, match="missing Verizon columns"):
        biz.read_verizon_tables(tmp_path)


# ---------------- optional: real user files ----------------
SAMPLES = Path(__file__).resolve().parents[1] / "data/external/claude-samples"


@pytest.mark.skipif(not (SAMPLES / "ibm_breach_statistics_malformed_lines.txt").exists(), reason="real sample files not present")
def test_real_malformed_ibm_rows_load_without_loss(tmp_path):
    txt = (SAMPLES / "ibm_breach_statistics_malformed_lines.txt").read_text(encoding="utf-8").splitlines()
    bad = [json.loads(m.group(3)) for ln in txt if (m := re.match(r"Línea (\d+) \(tiene (\d+) campos\): (\[.*\])$", ln))]
    clean = list(csv.reader((SAMPLES / "ibm_breach_statistics.sample.csv").open(encoding="utf-8")))
    p = tmp_path / "combined.csv"
    with p.open("w", encoding="utf-8", newline="") as fh:
        csv.writer(fh).writerows(clean + bad)
    df, q, rep = biz.read_ibm_statistics(p)
    assert len(bad) == 120 and len(q) == 0 and rep["rows_loaded"] == len(clean) - 1 + len(bad)
    assert df.loc[df.metric_id == "M001", "value"].iloc[0] == 4.99                      # headline metric recovered
    ind = df[df.category == "Industry Costs"]
    assert len(ind) == 17 and ind["industry"].notna().all()                              # all industries resolved
    assert (df["parse_status"] == "ambiguous_middle").sum() > 0                          # ambiguity is reported, not hidden
    amb = df[df.parse_status == "ambiguous_middle"]
    assert amb[["industry", "organization_size", "incident_type", "technology_context", "comparison_group"]].isna().all().all()


@pytest.mark.parametrize("extra", [1, -2])
def test_anchor_violations_are_also_quarantined_in_irregular_rows(ibm_file, extra):
    row = base_row("M910")
    row = with_extra_empty(row, 9) if extra > 0 else row[:9] + row[11:]       # 19 fields or 16 fields
    year_idx = len(row) - 5
    row[year_idx] = "20x9"                                                    # tail misaligned
    line(row, ibm_file)
    df, q, _ = biz.read_ibm_statistics(ibm_file)
    assert df.empty and len(q) == 1 and "year" in q.loc[0, "reason"]
    bad_value = with_extra_empty(base_row("M911", value="n/a"), 9)
    line(bad_value, ibm_file)
    assert len(biz.read_ibm_statistics(ibm_file)[1]) == 2


def test_extra_non_empty_field_is_never_deleted(ibm_file):
    """A row whose surplus field is NOT empty cannot be repaired by deleting empties: it must not lose data."""
    row = base_row("M912", industry="Retail", technology_context="Cloud", comparison_group="X", incident_type="Y",
                   organization_size="Large", comparison_value="3")       # all six optional slots populated
    row = row[:13] + ["SURPLUS"] + row[13:]                                # 19 fields, no empty to remove
    line(row, ibm_file)
    df, q, _ = biz.read_ibm_statistics(ibm_file)
    assert df.empty and len(q) == 1 and "empty fields" in q.loc[0, "reason"]
