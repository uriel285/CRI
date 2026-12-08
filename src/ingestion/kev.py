"""CISA Known Exploited Vulnerabilities (KEV) ingestion.

Docs: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
KEV is a curated catalog; absence from it does NOT mean a CVE is unexploited.
"""
from __future__ import annotations

import json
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
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
CORE_FIELDS = ("cveID", "vendorProject", "product", "dateAdded")
COLUMNS = ["cve_id", "kev_vendor_project", "kev_product", "kev_name", "kev_date_added",
           "kev_short_description", "kev_required_action", "kev_due_date",
           "kev_ransomware_use", "kev_notes", "kev_cwes"]


def validate_kev_payload(payload: Any) -> dict[str, Any]:
    """Validate structure of the KEV JSON feed."""
    if not isinstance(payload, dict):
        raise ValidationError("KEV payload is not a JSON object")
    vulns = payload.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise ValidationError("KEV payload missing 'vulnerabilities' list")
    if not vulns:
        raise ValidationError("KEV catalog is empty; refusing to treat as valid")
    for i, v in enumerate(vulns):
        missing = [f for f in CORE_FIELDS if not isinstance(v, dict) or not v.get(f)]
        if missing:
            raise ValidationError(f"KEV entry #{i} missing fields: {missing}")
        if not CVE_RE.match(str(v["cveID"]).strip().upper()):
            raise ValidationError(f"KEV entry #{i} has malformed cveID: {v['cveID']!r}")
    return payload


def download_kev(cfg: dict[str, Any], *, session: Any = None, sleep=None) -> tuple[bytes, dict[str, Any]]:
    """Download and validate the feed. Returns original bytes and metadata."""
    c = cfg["sources"]["kev"]
    kwargs = {"sleep": sleep} if sleep else {}
    resp = http_get(c["url"], session=session, timeout=c["timeout_seconds"],
                    max_retries=int(c["max_retries"]), **kwargs)
    raw = resp.content
    try:
        payload = validate_kev_payload(json.loads(raw))
    except ValueError as exc:
        raise ValidationError(f"KEV returned invalid JSON: {exc}") from exc
    meta = {"source": "CISA KEV", "url": c["url"], "retrieved_at": utc_now().isoformat(),
            "catalog_version": payload.get("catalogVersion"),
            "date_released": payload.get("dateReleased"),
            "declared_count": payload.get("count"), "n_records": len(payload["vulnerabilities"]),
            "sha256": sha256_bytes(raw)}
    return raw, meta


def save_raw(raw: bytes, meta: dict[str, Any], raw_dir) -> Path:
    """Store original bytes plus a metadata sidecar (data first, then metadata)."""
    slug = timestamp_slug(datetime.fromisoformat(meta["retrieved_at"]))
    path = atomic_write_bytes(Path(raw_dir) / f"kev_{slug}.json", raw)
    atomic_write_json(Path(raw_dir) / f"kev_{slug}.meta.json", meta)
    return path


def parse_kev(payload: dict[str, Any]) -> pd.DataFrame:
    """Flatten KEV entries to a DataFrame with a fixed schema."""
    validate_kev_payload(payload)
    rows = [{
        "cve_id": v["cveID"].strip().upper(), "kev_vendor_project": v.get("vendorProject"),
        "kev_product": v.get("product"), "kev_name": v.get("vulnerabilityName"),
        "kev_date_added": v.get("dateAdded"), "kev_short_description": v.get("shortDescription"),
        "kev_required_action": v.get("requiredAction"), "kev_due_date": v.get("dueDate"),
        "kev_ransomware_use": v.get("knownRansomwareCampaignUse"), "kev_notes": v.get("notes"),
        "kev_cwes": ";".join(v.get("cwes") or []) or None,
    } for v in payload["vulnerabilities"]]
    return pd.DataFrame(rows, columns=COLUMNS)


def main() -> None:
    """CLI: ``python -m src.ingestion.kev``."""
    setup_logging()
    cfg = load_config()
    raw, meta = download_kev(cfg)
    path = save_raw(raw, meta, resolve_path(cfg["paths"]["raw_kev"]))
    logger.info("Saved KEV catalog (%d entries) to %s", meta["n_records"], path)


if __name__ == "__main__":
    try:
        main()
    except IngestionError as exc:
        raise SystemExit(f"KEV ingestion failed: {exc}")
