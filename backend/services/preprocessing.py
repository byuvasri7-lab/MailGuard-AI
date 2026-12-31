"""Shared text normalisation for MailGuard AI (must match ml/prepare_data.py)."""
from __future__ import annotations

import html
import re

TAG_RE = re.compile(r"<[^>]+>")
URL_RE = re.compile(r"(?:https?://|www\.)\S+", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
LONG_NUM_RE = re.compile(r"\b\d{4,}\b")
WS_RE = re.compile(r"\s+")


def clean_text(text: str) -> str:
    """Lower-case, strip HTML, replace URLs/emails/long numbers with tokens."""
    if not isinstance(text, str):
        return ""
    value = html.unescape(text)
    value = TAG_RE.sub(" ", value)
    value = value.lower()
    value = URL_RE.sub(" __url__ ", value)
    value = EMAIL_RE.sub(" __email__ ", value)
    value = LONG_NUM_RE.sub(" __num__ ", value)
    value = WS_RE.sub(" ", value).strip()
    return value
