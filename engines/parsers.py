"""
FluxGuard — Input parsers.

All functions that produce datetime objects ALWAYS return timezone-aware
UTC datetimes (tzinfo=timezone.utc).  This eliminates the class of bugs
caused by mixing naive and aware datetimes across sources.
"""
from __future__ import annotations

import csv
import hashlib
import io
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from openpyxl import load_workbook


# ---------------------------------------------------------------------------
# Hashing
# ---------------------------------------------------------------------------

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# Datetime parsing — always returns UTC-aware or None
# ---------------------------------------------------------------------------

# Naive formats (local/operational records) — treated as UTC for demo.
# In production, inject a configurable tz parameter per client.
_NAIVE_FORMATS = (
    "%Y-%m-%d %H:%M",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d",
)

# Explicit UTC formats (log files)
_UTC_FORMATS = (
    "%Y-%m-%dT%H:%M:%SZ",
    "%Y-%m-%dT%H:%M:%S.%fZ",
)


def parse_dt_naive(value: Any) -> Optional[datetime]:
    """Parse an operational record timestamp (assumed UTC for demo)."""
    if value is None or str(value).strip() == "":
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    raw = str(value).strip()
    for fmt in _NAIVE_FORMATS:
        try:
            return datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return None


def parse_dt_utc(value: Any) -> Optional[datetime]:
    """Parse an explicit UTC timestamp from log files."""
    if value is None or str(value).strip() == "":
        return None
    raw = str(value).strip()
    for fmt in _UTC_FORMATS:
        try:
            return datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return None


# ---------------------------------------------------------------------------
# XLSX reader
# ---------------------------------------------------------------------------

def read_xlsx_first_row(data: bytes, filename: str = "<unknown>") -> Dict[str, Any]:
    """
    Read the first data row from an XLSX file.
    Raises ValueError with a clear message on parse failure.
    """
    try:
        wb = load_workbook(io.BytesIO(data), read_only=True, data_only=True)
    except Exception as exc:
        raise ValueError(f"Cannot open '{filename}' as XLSX: {exc}") from exc

    ws = wb.active
    rows = list(ws.iter_rows(values_only=True))
    if len(rows) < 2:
        raise ValueError(
            f"'{filename}' must have a header row and at least one data row; got {len(rows)} rows."
        )
    headers = [str(h) if h is not None else "" for h in rows[0]]
    values = list(rows[1])
    return dict(zip(headers, values))


# ---------------------------------------------------------------------------
# CSV reader
# ---------------------------------------------------------------------------

def read_log_csv(data: bytes, filename: str = "<unknown>") -> List[Dict[str, Any]]:
    """
    Parse a UTF-8 CSV log file.
    Returns a list of dicts (one per row).
    Raises ValueError on empty or header-only files.
    """
    try:
        text = data.decode("utf-8", errors="replace")
    except Exception as exc:
        raise ValueError(f"Cannot decode '{filename}' as UTF-8: {exc}") from exc

    reader = csv.DictReader(io.StringIO(text))
    rows = list(reader)
    if not rows:
        raise ValueError(f"'{filename}' contains no data rows.")
    return rows
