"""Small shared helpers: time, identifiers, scoring labels, and text cleanup."""

from __future__ import annotations

import hashlib
import re
import secrets
from datetime import datetime, timezone
from typing import Any


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_now() -> str:
    return utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")


def compact_stamp() -> str:
    return utc_now().strftime("%Y%m%dT%H%M%SZ")


def make_scan_id(prefix: str) -> str:
    return f"{prefix}-{compact_stamp()}-{secrets.token_hex(3)}"


def stable_id(prefix: str, *parts: Any, length: int = 8) -> str:
    digest = hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()
    return f"{prefix}-{digest[:length]}"


def clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))


def round1(value: float) -> float:
    return round(float(value) + 1e-9, 1)


def truncate(text: Any, limit: int = 500) -> str:
    clean = re.sub(r"\s+", " ", str(text or "")).strip()
    if len(clean) <= limit:
        return clean
    return clean[: max(0, limit - 1)].rstrip() + "…"


def severity_from_cvss(score: Any) -> str:
    try:
        value = float(score)
    except (TypeError, ValueError):
        return ""
    if value >= 9.0:
        return "CRITICAL"
    if value >= 7.0:
        return "HIGH"
    if value >= 4.0:
        return "MEDIUM"
    if value > 0:
        return "LOW"
    return "NONE"


def priority_label(score: Any) -> str:
    try:
        value = float(score)
    except (TypeError, ValueError):
        value = 0.0
    if value >= 80.0:
        return "critical"
    if value >= 60.0:
        return "high"
    if value >= 40.0:
        return "medium"
    if value > 0.0:
        return "low"
    return "none"


def md_escape(text: Any) -> str:
    """Escape a value for a Markdown table cell."""
    return str(text if text is not None else "").replace("|", "\\|").replace("\n", " ").strip()


def humanize_list(items: list[str] | tuple[str, ...], limit: int = 4) -> str:
    clean = [str(i) for i in items if str(i).strip()]
    if not clean:
        return ""
    if len(clean) <= limit:
        return ", ".join(clean)
    return ", ".join(clean[:limit]) + f" (+{len(clean) - limit} more)"
