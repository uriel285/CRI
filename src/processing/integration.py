"""Integration of NVD, KEV and EPSS into the analytical vulnerability dataset.

Universe: CVEs published in the NVD window. KEV and EPSS are left-joined onto it.

Missing-data rules:
- ``is_kev`` is a nullable boolean. If the KEV catalog was loaded, CVEs not listed are ``False``
  (meaning only "not in the catalog", NOT "not exploited"). If the catalog was NOT loaded, every
  value is ``<NA>`` (unknown), never ``False``.
- A CVE absent from the EPSS snapshot keeps ``epss = NaN`` (missing, not zero risk).
- Business-impact statistics are never joined to CVE rows.
"""
from __future__ import annotations

import gzip
import io
import json
import logging
import re
from pathlib import Path
from typing import Any, Optional

import pandas as pd

from src.common import (ValidationError, atomic_write_bytes, atomic_write_json, load_config,
                        resolve_path, setup_logging, utc_now)
from src.ingestion import epss as epss_ingest
from src.ingestion import kev as kev_ingest
from src.ingestion import nvd as nvd_ingest
from src.ingestion.business_impact import load_business_impact
from src.processing.cleaning import clean_epss, clean_kev, clean_nvd

logger = logging.getLogger(__name__)

REQUIRED_OUTPUT_COLUMNS = ["cve_id", "published", "cvss", "cvss_version", "is_kev", "epss",
                           "epss_percentile", "epss_snapshot_date"]


# ---------------------------------------------------------------- raw snapshot loaders
def latest_file(directory: Path, pattern: str) -> Path:
    """Latest snapshot by timestamped filename (``<src>_YYYYmmddTHHMMSSZ.*`` sorts chronologically)."""
    files = sorted(Path(directory).glob(pattern))
    if not files:
        raise FileNotFoundError(
            f"No raw files matching '{pattern}' in {directory}. Run the matching ingestion module "
            f"(python -m src.ingestion.<nvd|kev|epss>) or place the files there manually.")
    return files[-1]


def _read_meta(path: Path) -> dict[str, Any]:
    meta_path = path.with_name(re.sub(r"\.(json|csv\.gz)$", ".meta.json", path.name))
    if not meta_path.exists():
        logger.warning("Metadata sidecar %s not found; retrieval timestamp unknown", meta_path.name)
        return {}
    return json.loads(meta_path.read_text(encoding="utf-8"))


def load_nvd_snapshot(path) -> tuple[pd.DataFrame, dict]:
    """Parse any supported NVD file (snapshot, wrapper JSON, bare list, JSONL)."""
    items, meta = nvd_ingest.load_nvd_file(path)
    meta = {**meta, "is_partial_sample": bool(meta.get("sample_metadata"))}
    return nvd_ingest.parse_nvd_items(items), meta


def load_kev_file(path) -> tuple[pd.DataFrame, dict]:
    """Parse a KEV JSON file. ``is_partial_sample`` is True when the file declares ``sample_metadata``
    (then a CVE absent from it is NOT known to be absent from the real catalog)."""
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    meta = {k: v for k, v in payload.items() if k != "vulnerabilities"} if isinstance(payload, dict) else {}
    meta.update({"file": Path(path).name, "is_partial_sample": bool(meta.get("sample_metadata"))})
    return kev_ingest.parse_kev(payload), meta


def load_epss_file(path) -> tuple[pd.DataFrame, dict]:
    """Parse an EPSS CSV or CSV.gz snapshot, including its ``#model_version,score_date`` header."""
    df, header = epss_ingest.parse_epss_bytes(Path(path).read_bytes())
    return df, {"file": Path(path).name, "snapshot_score_date": header["score_date"],
                "model_version": header["model_version"], "n_records": len(df)}


def load_raw_nvd(raw_dir: Path) -> tuple[pd.DataFrame, dict]:
    path = latest_file(raw_dir, "nvd_*.json")
    df, meta = load_nvd_snapshot(path)
    return df, {**meta, "file": path.name}


def load_raw_kev(raw_dir: Path) -> tuple[pd.DataFrame, dict]:
    path = latest_file(raw_dir, "kev_????????T??????Z.json")
    df, meta = load_kev_file(path)
    return df, {**meta, **_read_meta(path), "file": path.name}


def load_raw_epss(raw_dir: Path) -> tuple[pd.DataFrame, dict]:
    path = latest_file(raw_dir, "epss_*.csv.gz")
    df, meta = load_epss_file(path)
    return df, {**meta, **_read_meta(path), "file": path.name}


# ---------------------------------------------------------------- integration
def integrate(nvd: pd.DataFrame, kev: Optional[pd.DataFrame], epss: Optional[pd.DataFrame],
              epss_snapshot_date: Optional[str] = None, kev_complete: bool = True) -> pd.DataFrame:
    """Left-join cleaned KEV and EPSS onto cleaned NVD records.

    ``kev=None`` / ``epss=None`` mean the source was not loaded (unknown), which yields missing
    values rather than False/0. ``kev_complete=False`` (e.g. a partial KEV sample) means a CVE not
    found in ``kev`` is UNKNOWN (``<NA>``), because it may still be in the real catalog; matches
    remain ``True``.
    """
    out = nvd.copy()
    if kev is not None:
        kev_cols = kev.drop_duplicates("cve_id").set_index("cve_id")
        out = out.merge(kev_cols.reset_index(), on="cve_id", how="left")
        in_kev = out["cve_id"].isin(set(kev["cve_id"]))
        out["is_kev"] = (in_kev if kev_complete else in_kev.where(in_kev, pd.NA)).astype("boolean")
    else:
        out["is_kev"] = pd.Series(pd.NA, index=out.index, dtype="boolean")
    if epss is not None:
        out = out.merge(epss[["cve_id", "epss", "epss_percentile"]], on="cve_id", how="left")
        snap = epss_snapshot_date[:10] if epss_snapshot_date else None
    else:
        out["epss"], out["epss_percentile"] = float("nan"), float("nan")
        snap = None
    out["epss_snapshot_date"] = pd.Series(snap, index=out.index, dtype="string")
    return out.sort_values("cve_id", kind="stable").reset_index(drop=True)


def validate_integrated(df: pd.DataFrame) -> None:
    """Raise ``ValidationError`` if the analytical dataset violates basic integrity rules."""
    missing = [c for c in REQUIRED_OUTPUT_COLUMNS if c not in df.columns]
    if missing:
        raise ValidationError(f"Integrated dataset missing columns: {missing}")
    if df["cve_id"].isna().any() or df["cve_id"].duplicated().any():
        raise ValidationError("cve_id must be non-null and unique in the integrated dataset")
    if str(df["is_kev"].dtype) != "boolean":
        raise ValidationError(f"is_kev must be nullable boolean, got {df['is_kev'].dtype}")
    for col, hi in (("cvss", 10), ("epss", 1), ("epss_percentile", 1)):
        if not df[col].dropna().between(0, hi).all():
            raise ValidationError(f"{col} contains values outside [0, {hi}]")


def build_from_files(nvd_file, kev_file=None, epss_file=None, *, out_dir, cfg: Optional[dict[str, Any]] = None,
                     business_csv=None, origin: str = "full") -> pd.DataFrame:
    """Clean, integrate, validate and write the analytical dataset from explicit file paths.

    ``origin`` ('full' | 'samples') is recorded in ``dataset_metadata.json``. A partial KEV sample
    yields ``is_kev = <NA>`` for CVEs it does not list. Outputs: ``vulnerabilities.parquet``,
    ``dataset_metadata.json`` and, if ``business_csv`` is given, ``business_impact.csv``.
    """
    cfg = cfg or load_config()
    out_dir = Path(out_dir)
    nvd_raw, nvd_meta = load_nvd_snapshot(nvd_file)
    nvd_clean, nvd_report = clean_nvd(nvd_raw, cfg["scoring"]["cvss_version_preference"])
    kev_clean = kev_meta = kev_report = epss_clean = epss_meta = epss_report = None
    if kev_file is not None:
        kev_raw, kev_meta = load_kev_file(kev_file)
        kev_clean, kev_report = clean_kev(kev_raw)
    else:
        logger.warning("KEV unavailable; is_kev will be <NA> (unknown) for all CVEs.")
    if epss_file is not None:
        epss_raw, epss_meta = load_epss_file(epss_file)
        epss_clean, epss_report = clean_epss(epss_raw)
    else:
        logger.warning("EPSS unavailable; epss will be missing for all CVEs.")
    kev_complete = not (kev_meta or {}).get("is_partial_sample", False)
    snap = (epss_meta or {}).get("snapshot_score_date")
    df = integrate(nvd_clean, kev_clean, epss_clean, snap, kev_complete=kev_complete)
    validate_integrated(df)

    buf = io.BytesIO()
    df.to_parquet(buf, engine="pyarrow", index=False)
    atomic_write_bytes(out_dir / "vulnerabilities.parquet", buf.getvalue())
    business_rows = None
    if business_csv is not None:
        business = load_business_impact(business_csv)
        business_rows = len(business)
        atomic_write_bytes(out_dir / "business_impact.csv", business.to_csv(index=False).encode("utf-8"))
    kev_ids = set(kev_clean["cve_id"]) if kev_clean is not None else set()
    metadata = {
        "built_at": utc_now().isoformat(), "data_origin": origin, "n_rows": len(df),
        "sources": {"nvd": nvd_meta, "kev": kev_meta, "epss": epss_meta},
        "quality": {"nvd": nvd_report, "kev": kev_report, "epss": epss_report},
        "coverage": {
            "kev_loaded": kev_clean is not None, "kev_complete": kev_complete if kev_clean is not None else None,
            "epss_loaded": epss_clean is not None,
            "cves_in_kev": int(df["is_kev"].fillna(False).sum()),
            "cves_kev_unknown": int(df["is_kev"].isna().sum()),
            "kev_catalog_entries_outside_nvd_window": len(kev_ids - set(df["cve_id"])),
            "cves_missing_epss": int(df["epss"].isna().sum()),
            "cves_missing_cvss": int(df["cvss"].isna().sum()),
            "business_impact_rows": business_rows},
        "notes": ["is_kev=False means only 'not in the KEV catalog', not 'not exploited'.",
                  "is_kev=<NA> means KEV status is unknown (catalog unavailable or only a partial sample).",
                  "Historical KEV/EPSS trends cannot be reconstructed from latest snapshots."]
              + (["DATA ORIGIN = SAMPLES: partial samples for code validation; NOT research findings."]
                 if origin == "samples" else []),
    }
    atomic_write_json(out_dir / "dataset_metadata.json", metadata)
    logger.info("Built vulnerabilities.parquet (%s) with %d rows", origin, len(df))
    return df


def build_vulnerability_dataset(cfg: Optional[dict[str, Any]] = None) -> pd.DataFrame:
    """Build from the latest raw snapshots produced by the ingestion CLIs (``data/raw/*``).

    NVD is mandatory; missing KEV/EPSS raw files degrade to unknown/missing.
    """
    cfg = cfg or load_config()
    paths = {k: resolve_path(v) for k, v in cfg["paths"].items()}
    nvd_file = latest_file(paths["raw_nvd"], "nvd_*.json")
    def optional(directory: Path, pattern: str, label: str):
        try:
            return latest_file(directory, pattern)
        except FileNotFoundError as exc:
            logger.warning("%s unavailable. %s", label, exc)
            return None
    kev_file = optional(paths["raw_kev"], "kev_????????T??????Z.json", "KEV")
    epss_file = optional(paths["raw_epss"], "epss_*.csv.gz", "EPSS")
    return build_from_files(nvd_file, kev_file, epss_file, out_dir=paths["processed"], cfg=cfg,
                            business_csv=paths["raw_business"] / "business_impact.csv", origin="full")


def main() -> None:
    """CLI: ``python -m src.processing.integration``."""
    setup_logging()
    try:
        build_vulnerability_dataset()
    except FileNotFoundError as exc:
        raise SystemExit(f"Cannot build dataset: {exc}")


if __name__ == "__main__":
    main()
