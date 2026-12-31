"""Privacy masking utilities for scan_history storage (DR-01, DR-02, SR-05)."""
from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit

import config

EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-])([A-Za-z0-9._%+-]*)(@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
LONG_NUM_RE = re.compile(r"\b\d{6,}\b")


def mask_text(text: str) -> str:
    """Mask email addresses and long numeric sequences (OTPs, card/account numbers)."""
    if not text:
        return ""
    masked = EMAIL_RE.sub(lambda m: f"{m.group(1)}***{m.group(3)}", text)
    masked = LONG_NUM_RE.sub(lambda m: "*" * max(len(m.group(0)) - 2, 4) + m.group(0)[-2:], masked)
    return masked


def mask_url(raw_url: str) -> str:
    """Strip sensitive query strings and fragments before persisting URLs (DR-02)."""
    try:
        parsed = urlsplit(raw_url)
        if parsed.query or parsed.fragment:
            return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))
        return raw_url
    except ValueError:
        return raw_url


def make_preview(body: str, max_chars: int = config.PREVIEW_MAX_CHARS) -> str:
    """Return a short masked preview of the email body (never store the full body)."""
    compact = " ".join((body or "").split())
    masked = mask_text(compact)
    if len(masked) <= max_chars:
        return masked
    return masked[:max_chars].rstrip() + "..."
