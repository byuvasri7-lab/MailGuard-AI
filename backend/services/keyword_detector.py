"""Categorised phishing and spam keyword detector for MailGuard AI.

Uses transparent word/phrase matching only — never hardcodes complete emails.
"""
from __future__ import annotations

import re

KEYWORD_CATEGORIES: dict[str, tuple[str, ...]] = {
    "credential": (
        "password",
        "otp",
        "one-time password",
        "pin",
        "cvv",
        "card number",
        "card information",
        "bank details",
        "kyc",
        "ssn",
    ),
    "urgency": (
        "urgent",
        "immediately",
        "act now",
        "expires",
        "suspended",
        "suspension",
        "account locked",
        "will be closed",
        "final warning",
        "limited time",
        "within 2 hours",
    ),
    "verification": (
        "verify",
        "confirm your login",
        "update your card",
        "update your account",
        "unusual login",
        "security alert",
        "login details",
        "payment failed",
    ),
    "promotional": (
        "free",
        "winner",
        "congratulations",
        "cashback",
        "limited stock",
        "claim your",
        "discount",
        "earn money",
        "reply yes",
        "buy now",
        "cheapest",
    ),
    "bulk_marker": (
        "unsubscribe",
    ),
}

# Compile boundary-aware regexes once for predictable performance.
_COMPILED_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = []
for _category, _terms in KEYWORD_CATEGORIES.items():
    for _term in _terms:
        _pattern = re.compile(rf"(?<![a-z0-9]){re.escape(_term)}(?![a-z0-9])", re.IGNORECASE)
        _COMPILED_PATTERNS.append((_category, _term, _pattern))

_PERCENT_OFF_RE = re.compile(r"\b\d{1,2}%\s*off\b", re.IGNORECASE)


def detect_keywords(subject: str, body: str) -> list[dict]:
    """Return deduplicated keyword findings: [{'keyword': str, 'category': str}]."""
    combined = f"{subject or ''}\n{body or ''}"
    findings: list[dict] = []
    seen: set[str] = set()

    for category, term, pattern in _COMPILED_PATTERNS:
        if term in seen:
            continue
        if pattern.search(combined):
            seen.add(term)
            findings.append({"keyword": term, "category": category})

    pct_match = _PERCENT_OFF_RE.search(combined)
    if pct_match:
        label = pct_match.group(0).lower()
        if label not in seen:
            seen.add(label)
            findings.append({"keyword": label, "category": "promotional"})

    return findings


def keyword_list(findings: list[dict]) -> list[str]:
    """Extract flat deduplicated keyword strings from detect_keywords() output."""
    return [item["keyword"] for item in findings]
