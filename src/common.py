"""Shared utilities: configuration, logging, resilient HTTP and atomic file writes."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Optional

import requests
import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[1]
RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})

logger = logging.getLogger(__name__)


class IngestionError(RuntimeError):
    """Raised when data cannot be retrieved or stored reliably."""


class ValidationError(IngestionError):
    """Raised when retrieved or supplied data fails schema/range validation."""


def load_config(path: Optional[os.PathLike] = None) -> dict[str, Any]:
    """Load ``config.yaml`` (defaults to the repository root file)."""
    cfg_path = Path(path) if path else PROJECT_ROOT / "config.yaml"
    if not cfg_path.exists():
        raise FileNotFoundError(f"Configuration file not found: {cfg_path}")
    with cfg_path.open("r", encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh)
    if not isinstance(cfg, dict):
        raise ValueError(f"Configuration file {cfg_path} is empty or malformed")
    return cfg


def resolve_path(relative: str) -> Path:
    """Resolve a config path relative to the project root."""
    p = Path(relative)
    return p if p.is_absolute() else PROJECT_ROOT / p


def setup_logging(level: str = "INFO") -> None:
    """Configure console logging once."""
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
    )


def utc_now() -> datetime:
    """Timezone-aware current UTC time."""
    return datetime.now(timezone.utc)


def timestamp_slug(dt: datetime) -> str:
    """Filesystem-safe UTC timestamp, e.g. ``20260101T120000Z``."""
    return dt.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def sha256_bytes(data: bytes) -> str:
    """Hex SHA-256 digest."""
    return hashlib.sha256(data).hexdigest()


def atomic_write_bytes(path: os.PathLike, data: bytes) -> Path:
    """Write bytes atomically: temp file in the same directory, then ``os.replace``.

    A failure at any point leaves any pre-existing file untouched and no partial file behind.
    """
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, target)
    except BaseException:
        if os.path.exists(tmp_name):
            os.remove(tmp_name)
        raise
    return target


def atomic_write_json(path: os.PathLike, obj: Any) -> Path:
    """Serialize ``obj`` fully in memory, then write atomically (serialization errors are safe)."""
    payload = json.dumps(obj, ensure_ascii=False, indent=None).encode("utf-8")
    return atomic_write_bytes(path, payload)


def _parse_retry_after(value: Optional[str]) -> Optional[float]:
    try:
        return float(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def http_get(
    url: str,
    *,
    session: Any = None,
    params: Optional[Mapping[str, Any]] = None,
    headers: Optional[Mapping[str, str]] = None,
    timeout: float = 60,
    max_retries: int = 3,
    backoff_factor: float = 2.0,
    retry_statuses: frozenset[int] = RETRY_STATUSES,
    sleep: Callable[[float], None] = time.sleep,
) -> requests.Response:
    """GET with retries on transient errors (429/5xx, connection errors, timeouts).

    Raises:
        IngestionError: on non-retryable HTTP status, or when retries are exhausted.
    Header values (e.g. API keys) are never logged.
    """
    client = session if session is not None else requests
    last_error = "unknown"
    for attempt in range(max_retries + 1):
        retry_after: Optional[float] = None
        try:
            resp = client.get(url, params=params, headers=headers, timeout=timeout)
        except (requests.ConnectionError, requests.Timeout) as exc:
            last_error = f"{type(exc).__name__}: {exc}"
        else:
            if resp.status_code == 200:
                return resp
            if resp.status_code not in retry_statuses:
                raise IngestionError(f"HTTP {resp.status_code} from {url} (not retryable)")
            last_error = f"HTTP {resp.status_code}"
            retry_after = _parse_retry_after(resp.headers.get("Retry-After"))
        if attempt < max_retries:
            delay = retry_after if retry_after is not None else backoff_factor**attempt
            logger.warning("Transient failure (%s); retry %d/%d in %.1fs",
                           last_error, attempt + 1, max_retries, delay)
            sleep(delay)
    raise IngestionError(
        f"Giving up on {url} after {max_retries + 1} attempts; last error: {last_error}"
    )
