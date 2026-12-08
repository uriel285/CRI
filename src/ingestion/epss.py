"""FIRST EPSS ingestion (latest daily snapshot).

Docs: https://www.first.org/epss/data.html
EPSS is an external model by FIRST; this project only consumes its output.
Historical comparisons cannot be reconstructed from a single latest snapshot.
"""
from __future__ import annotations

import gzip
import io
import logging
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

import pandas as pd

from src.common import (IngestionError, ValidationError, atomic_write_bytes, atomic_write_json,
                        http_get, load_config, resolve_path, setup_logging, sha256_bytes,
                        timestamp_slug, utc_now)

logger = logging.getLogger(__name__)
COLUMNS = ["cve_id", "epss", "epss_percentile"]


def parse_epss_bytes(gz_bytes: bytes) -> tuple[pd.DataFrame, dict[str, Optional[str]]]:
    """Decompress (if gzip), validate and parse an EPSS CSV snapshot.

    Returns the DataFrame (cve_id, epss, epss_percentile) and header metadata
    (``score_date`` and ``model_version`` parsed from the leading comment line).
    """
    try:
        raw = gzip.decompress(gz_bytes) if gz_bytes[:2] == b"\x1f\x8b" else gz_bytes   # gzip or plain CSV
        text = raw.decode("utf-8")
    except (OSError, EOFError, UnicodeDecodeError) as exc:
        raise ValidationError(f"EPSS payload is not a valid gzip/UTF-8 file: {exc}") from exc
    first = text.split("\n", 1)[0]
    header_meta: dict[str, Optional[str]] = {"score_date": None, "model_version": None}
    skip = 0
    if first.startswith("#"):
        skip = 1
        for key in header_meta:
            m = re.search(rf"{key}:([^,\s]+)", first)
            header_meta[key] = m.group(1) if m else None
    else:
        logger.warning("EPSS file has no metadata comment line; snapshot date unknown")
    try:
        df = pd.read_csv(io.StringIO(text), skiprows=skip)
    except Exception as exc:  # pandas raises several parser errors
        raise ValidationError(f"EPSS CSV could not be parsed: {exc}") from exc
    if not {"cve", "epss", "percentile"}.issubset(df.columns):
        raise ValidationError(f"EPSS CSV columns {list(df.columns)} lack cve/epss/percentile")
    if df.empty:
        raise ValidationError("EPSS snapshot contains no rows")
    out = pd.DataFrame({"cve_id": df["cve"].astype(str).str.strip().str.upper(),
                        "epss": pd.to_numeric(df["epss"], errors="coerce"),
                        "epss_percentile": pd.to_numeric(df["percentile"], errors="coerce")})
    if out[["epss", "epss_percentile"]].isna().any().any():
        raise ValidationError("EPSS snapshot has non-numeric epss/percentile values")
    if not out["epss"].between(0, 1).all() or not out["epss_percentile"].between(0, 1).all():
        raise ValidationError("EPSS snapshot has values outside [0, 1]")
    return out[COLUMNS], header_meta


def download_epss(cfg: dict[str, Any], *, session: Any = None, sleep=None) -> tuple[bytes, dict[str, Any]]:
    """Download and validate the snapshot. Returns original bytes and metadata."""
    c = cfg["sources"]["epss"]
    kwargs = {"sleep": sleep} if sleep else {}
    resp = http_get(c["url"], session=session, timeout=c["timeout_seconds"],
                    max_retries=int(c["max_retries"]), **kwargs)
    raw = resp.content
    df, hdr = parse_epss_bytes(raw)
    meta = {"source": "FIRST EPSS", "url": c["url"], "retrieved_at": utc_now().isoformat(),
            "snapshot_score_date": hdr["score_date"], "model_version": hdr["model_version"],
            "n_records": int(len(df)), "sha256": sha256_bytes(raw)}
    return raw, meta


def save_raw(raw: bytes, meta: dict[str, Any], raw_dir) -> Path:
    """Preserve the original snapshot bytes and a metadata sidecar."""
    slug = timestamp_slug(datetime.fromisoformat(meta["retrieved_at"]))
    path = atomic_write_bytes(Path(raw_dir) / f"epss_{slug}.csv.gz", raw)
    atomic_write_json(Path(raw_dir) / f"epss_{slug}.meta.json", meta)
    return path


def main() -> None:
    """CLI: ``python -m src.ingestion.epss``."""
    setup_logging()
    cfg = load_config()
    raw, meta = download_epss(cfg)
    path = save_raw(raw, meta, resolve_path(cfg["paths"]["raw_epss"]))
    logger.info("Saved EPSS snapshot (%s, %d rows) to %s",
                meta["snapshot_score_date"], meta["n_records"], path)


if __name__ == "__main__":
    try:
        main()
    except IngestionError as exc:
        raise SystemExit(f"EPSS ingestion failed: {exc}")
