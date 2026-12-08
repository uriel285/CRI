"""NVD CVE API 2.0 ingestion.

Docs: https://nvd.nist.gov/developers/vulnerabilities
Handles pagination, 120-day window limit, rate limiting, retries and validation. CVSS versions
are kept in separate columns and are never mixed.

NOTE: parsing follows the documented NVD JSON 2.0 schema; live-API behaviour could not be
verified in the development sandbox (network access denied) and must be confirmed on first run.
"""
from __future__ import annotations

import logging
import os
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Optional

import numpy as np
import pandas as pd

from src.common import (IngestionError, ValidationError, atomic_write_json, http_get,
                        load_config, resolve_path, setup_logging, timestamp_slug, utc_now)

logger = logging.getLogger(__name__)

COLUMNS = [
    "cve_id", "published", "last_modified", "vuln_status", "description",
    "cvss_v30_score", "cvss_v30_vector", "cvss_v31_score", "cvss_v31_vector",
    "cvss_v31_severity", "cvss_v40_score", "cvss_v40_vector", "cvss_v40_severity",
    "cvss_v31_source_type", "cvss_v30_source_type", "cvss_v40_source_type",
    "cvss_metrics_version", "attack_vector", "attack_complexity", "privileges_required",
    "user_interaction", "confidentiality_impact", "integrity_impact", "availability_impact",
    "cwe", "vendors", "products", "vendor_product_source",
]


def date_windows(start: datetime, end: datetime, max_days: int = 120) -> list[tuple[datetime, datetime]]:
    """Split [start, end] into consecutive windows of at most ``max_days`` (NVD limit)."""
    if end <= start:
        raise ValueError("end must be after start")
    windows, cur = [], start
    while cur < end:
        nxt = min(cur + timedelta(days=max_days), end)
        windows.append((cur, nxt))
        cur = nxt
    return windows


def _fmt(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000") + "+00:00"


def validate_page(payload: Any) -> dict[str, Any]:
    """Validate one NVD response page; raise ``ValidationError`` with a clear message."""
    if not isinstance(payload, dict):
        raise ValidationError(f"NVD response is not a JSON object (got {type(payload).__name__})")
    if not isinstance(payload.get("totalResults"), int):
        raise ValidationError("NVD response missing integer 'totalResults'")
    vulns = payload.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise ValidationError("NVD response missing 'vulnerabilities' list")
    for i, item in enumerate(vulns):
        cve = item.get("cve") if isinstance(item, dict) else None
        if not isinstance(cve, dict) or not cve.get("id"):
            raise ValidationError(f"NVD item #{i} lacks cve.id")
    return payload


def fetch_window(
    start: datetime, end: datetime, *, base_url: str, api_key: Optional[str],
    results_per_page: int = 2000, sleep_seconds: float = 6.5, timeout: float = 60,
    max_retries: int = 5, backoff_factor: float = 2.0, session: Any = None,
    sleep: Callable[[float], None] = time.sleep,
) -> list[dict[str, Any]]:
    """Retrieve every CVE published in [start, end], following pagination."""
    headers = {"apiKey": api_key} if api_key else None
    items: list[dict[str, Any]] = []
    start_index, total = 0, None
    while total is None or start_index < total:
        params = {"pubStartDate": _fmt(start), "pubEndDate": _fmt(end),
                  "resultsPerPage": results_per_page, "startIndex": start_index}
        resp = http_get(base_url, session=session, params=params, headers=headers,
                        timeout=timeout, max_retries=max_retries,
                        backoff_factor=backoff_factor,
                        retry_statuses=frozenset({403, 429, 500, 502, 503, 504}),  # NVD may use 403 for throttling
                        sleep=sleep)
        try:
            payload = validate_page(resp.json())
        except ValueError as exc:  # JSON decode error
            raise ValidationError(f"NVD returned invalid JSON: {exc}") from exc
        total = payload["totalResults"]
        page = payload["vulnerabilities"]
        if not page and start_index < total:
            raise ValidationError(f"NVD returned empty page at startIndex={start_index} of {total}")
        items.extend(page)
        start_index += len(page)
        logger.info("NVD window %s: %d/%d", _fmt(start)[:10], start_index, total)
        if start_index < total:
            sleep(sleep_seconds)
    return items


def fetch_nvd(cfg: dict[str, Any], *, now: Optional[datetime] = None, session: Any = None,
              sleep: Callable[[float], None] = time.sleep) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Fetch all CVEs published in the configured lookback window; dedupe by CVE id."""
    c = cfg["sources"]["nvd"]
    now = (now or utc_now()).replace(microsecond=0)
    start = now - timedelta(days=int(c["lookback_days"]))
    api_key = os.environ.get(c["api_key_env_var"]) or None
    pause = c["sleep_seconds_with_key"] if api_key else c["sleep_seconds_no_key"]
    if not api_key:
        logger.warning("%s not set: using the slower unauthenticated NVD rate limit",
                       c["api_key_env_var"])
    unique: dict[str, dict[str, Any]] = {}
    windows = date_windows(start, now, int(c["max_window_days"]))
    for w_start, w_end in windows:
        for item in fetch_window(
            w_start, w_end, base_url=c["base_url"], api_key=api_key,
            results_per_page=int(c["results_per_page"]), sleep_seconds=pause,
            timeout=c["timeout_seconds"], max_retries=int(c["max_retries"]),
            backoff_factor=float(c["backoff_factor"]), session=session, sleep=sleep,
        ):
            unique[item["cve"]["id"].strip().upper()] = item
        sleep(pause)
    meta = {"source": "NVD CVE API 2.0", "url": c["base_url"], "retrieved_at": now.isoformat(),
            "window_start": start.isoformat(), "window_end": now.isoformat(),
            "lookback_days": int(c["lookback_days"]), "n_windows": len(windows),
            "n_records": len(unique), "authenticated": bool(api_key)}
    return list(unique.values()), meta


def save_raw(items: list[dict[str, Any]], meta: dict[str, Any], raw_dir: os.PathLike) -> Path:
    """Atomically store the raw API items with metadata. Refuses empty snapshots."""
    if not items:
        raise ValidationError("NVD returned 0 records for the requested window; "
                              "refusing to write an empty snapshot")
    slug = timestamp_slug(datetime.fromisoformat(meta["retrieved_at"]))
    return atomic_write_json(Path(raw_dir) / f"nvd_{slug}.json",
                             {"metadata": meta, "vulnerabilities": items})


def _pick_metric(metrics: dict[str, Any], key: str) -> Optional[dict[str, Any]]:
    entries = metrics.get(key) or []
    if not entries:
        return None
    primary = [e for e in entries if e.get("type") == "Primary"]
    return (primary or entries)[0]


def _num(v: Any) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        return np.nan


def _cpe_parts(configurations: list[dict[str, Any]]) -> tuple[str, str]:
    vendors, products = set(), set()
    for conf in configurations or []:
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable", True):
                    continue
                parts = str(m.get("criteria", "")).split(":")
                if len(parts) > 4 and parts[0] == "cpe":
                    vendors.add(parts[3])
                    products.add(parts[4])
    return ";".join(sorted(vendors)), ";".join(sorted(products))


def _affected_parts(affected: list[dict[str, Any]]) -> tuple[str, str]:
    """Vendors/products from the CNA-supplied ``affected`` block (CVE JSON 5 semantics).

    An entry counts as affected when its ``defaultStatus`` is not 'unaffected' or when any listed
    version has status 'affected'. Used only as a fallback when NVD has no CPE configurations
    (typical for CVEs still 'Awaiting Analysis' / 'Deferred').
    """
    vendors, products = set(), set()
    for block in affected or []:
        for entry in block.get("affectedData", []) or []:
            versions = entry.get("versions") or []
            is_affected = (entry.get("defaultStatus") != "unaffected"
                           or any(v.get("status") == "affected" for v in versions))
            if is_affected and entry.get("vendor"):
                vendors.add(str(entry["vendor"]).strip().lower())
                if entry.get("product"):
                    products.add(str(entry["product"]).strip().lower())
    return ";".join(sorted(vendors)), ";".join(sorted(products))


def parse_cve(item: dict[str, Any]) -> dict[str, Any]:
    """Flatten one NVD item. Missing metrics stay NaN/None (never imputed)."""
    cve = item["cve"]
    metrics = cve.get("metrics") or {}
    v31, v30, v40 = (_pick_metric(metrics, k) for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"))
    d31 = (v31 or {}).get("cvssData", {})
    d30 = (v30 or {}).get("cvssData", {})
    d40 = (v40 or {}).get("cvssData", {})
    base, version = (d31, "3.1") if d31 else ((d30, "3.0") if d30 else ({}, None))
    desc = next((d.get("value") for d in cve.get("descriptions", []) if d.get("lang") == "en"), None)
    cwes = sorted({d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", [])
                   if d.get("value")})
    vendors, products = _cpe_parts(cve.get("configurations") or [])
    vp_source = "cpe" if (vendors or products) else None
    if vp_source is None:
        vendors, products = _affected_parts(cve.get("affected") or [])
        vp_source = "cna_affected" if (vendors or products) else None
    return {
        "cve_id": cve["id"].strip().upper(),
        "published": cve.get("published"), "last_modified": cve.get("lastModified"),
        "vuln_status": cve.get("vulnStatus"), "description": desc,
        "cvss_v30_score": _num(d30.get("baseScore")), "cvss_v30_vector": d30.get("vectorString"),
        "cvss_v31_score": _num(d31.get("baseScore")), "cvss_v31_vector": d31.get("vectorString"),
        "cvss_v31_severity": d31.get("baseSeverity"),
        "cvss_v40_score": _num(d40.get("baseScore")), "cvss_v40_vector": d40.get("vectorString"),
        "cvss_v40_severity": d40.get("baseSeverity"),
        "cvss_v31_source_type": (v31 or {}).get("type"), "cvss_v30_source_type": (v30 or {}).get("type"),
        "cvss_v40_source_type": (v40 or {}).get("type"),
        "cvss_metrics_version": version,
        "attack_vector": base.get("attackVector"), "attack_complexity": base.get("attackComplexity"),
        "privileges_required": base.get("privilegesRequired"),
        "user_interaction": base.get("userInteraction"),
        "confidentiality_impact": base.get("confidentialityImpact"),
        "integrity_impact": base.get("integrityImpact"),
        "availability_impact": base.get("availabilityImpact"),
        "cwe": ";".join(cwes) or None, "vendors": vendors or None, "products": products or None,
        "vendor_product_source": vp_source,
    }


def parse_nvd_items(items: list[dict[str, Any]]) -> pd.DataFrame:
    """Parse raw items into a flat DataFrame with a fixed schema (works for empty input)."""
    return pd.DataFrame([parse_cve(i) for i in items], columns=COLUMNS)


def load_nvd_file(path: os.PathLike) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Read NVD items from a saved file; returns ``(items, metadata)``.

    Accepts: this project's snapshot (``{"metadata":..., "vulnerabilities":[...]}``), a wrapper with
    top-level metadata keys plus ``vulnerabilities`` (e.g. extraction exports), a bare list, or JSON
    Lines with one ``{"cve": {...}}`` object per line. Items are validated like API pages.
    """
    import json
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"NVD file not found: {p}")
    text = p.read_text(encoding="utf-8")
    try:
        if p.suffix == ".jsonl":
            items, meta = [json.loads(line) for line in text.splitlines() if line.strip()], {}
        else:
            doc = json.loads(text)
            if isinstance(doc, list):
                items, meta = doc, {}
            elif isinstance(doc, dict) and isinstance(doc.get("vulnerabilities"), list):
                items = doc["vulnerabilities"]
                meta = doc.get("metadata") or {k: v for k, v in doc.items() if k != "vulnerabilities"}
            else:
                raise ValidationError(f"{p.name}: expected a list or an object with 'vulnerabilities'")
    except ValueError as exc:
        raise ValidationError(f"{p.name} is not valid JSON/JSONL: {exc}") from exc
    validate_page({"totalResults": len(items), "vulnerabilities": items})
    return items, {**meta, "file": p.name}


def main() -> None:
    """CLI: ``python -m src.ingestion.nvd``."""
    setup_logging()
    cfg = load_config()
    items, meta = fetch_nvd(cfg)
    path = save_raw(items, meta, resolve_path(cfg["paths"]["raw_nvd"]))
    logger.info("Saved %d NVD records to %s", len(items), path)


if __name__ == "__main__":
    try:
        main()
    except IngestionError as exc:
        raise SystemExit(f"NVD ingestion failed: {exc}")
