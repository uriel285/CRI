"""Executes the five notebooks end-to-end in SAMPLES mode as a regression test of the notebook code.

Skipped when the sample files or Jupyter kernel are unavailable. These runs validate that the code works; their
outputs are not research findings and are discarded (the notebooks on disk keep no outputs).
"""
import os
from pathlib import Path

import nbformat
import pytest

ROOT = Path(__file__).resolve().parents[1]
NOTEBOOKS = sorted((ROOT / "notebooks").glob("0*.ipynb"))
SAMPLES = ROOT / "data/external/claude-samples"
nbclient = pytest.importorskip("nbclient")

pytestmark = pytest.mark.skipif(not (SAMPLES / "nvd_cves_90d.sample.jsonl").exists(), reason="sample data not present")


def run(path: Path, env_mode: str):
    nb = nbformat.read(path, as_version=4)
    old = os.environ.get("CRI_DATA_MODE"); os.environ["CRI_DATA_MODE"] = env_mode
    try:
        nbclient.NotebookClient(nb, timeout=300, kernel_name="python3", resources={"metadata": {"path": str(path.parent)}}).execute()
    finally:
        os.environ.pop("CRI_DATA_MODE") if old is None else os.environ.__setitem__("CRI_DATA_MODE", old)
    return nb


def test_five_notebooks_are_present_and_have_no_stored_outputs():
    assert [p.name for p in NOTEBOOKS] == ["01_data_collection.ipynb", "02_data_cleaning.ipynb", "03_exploratory_analysis.ipynb",
                                           "04_statistical_analysis.ipynb", "05_risk_model_analysis.ipynb"]
    for p in NOTEBOOKS:
        nb = nbformat.read(p, as_version=4)
        assert not any(c.outputs for c in nb.cells if c.cell_type == "code"), f"{p.name} contains stored outputs"


def test_notebooks_run_in_samples_mode_in_order():
    for p in NOTEBOOKS:                                      # 02 builds the dataset that 03-05 read
        nb = run(p, "samples")
        errors = [o for c in nb.cells if c.cell_type == "code" for o in c.outputs if o.output_type == "error"]
        assert not errors, f"{p.name}: {errors}"
        text = "".join(o.get("text", "") for c in nb.cells if c.cell_type == "code" for o in c.outputs if o.output_type == "stream")
        assert "[Observation]" not in text, f"{p.name} printed an unlabeled observation in samples mode"


def test_full_mode_without_data_stops_with_actionable_message():
    from nbclient.exceptions import CellExecutionError
    with pytest.raises(CellExecutionError) as exc:
        run(NOTEBOOKS[0], "full")
    assert "python -m src.ingestion.nvd" in str(exc.value)
