"""Centralised configuration and risk thresholds for MailGuard AI (SRS 9 & 17.3)."""
from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

# Server & paths (secrets / overrides come from environment variables)
DEBUG = os.getenv("FLASK_DEBUG", "0") == "1"
HOST = os.getenv("HOST", "0.0.0.0")
PORT = int(os.getenv("PORT", "5000"))

MODEL_PATH = Path(
    os.getenv("MAILGUARD_MODEL_PATH", str(BASE_DIR.parent / "ml" / "models" / "mailguard_pipeline.joblib"))
).resolve()
DB_PATH = Path(os.getenv("MAILGUARD_DB_PATH", str(BASE_DIR / "mailguard.db"))).resolve()
CORS_ORIGINS = os.getenv("MAILGUARD_CORS_ORIGINS", "*")

# Optional admin token to protect destructive endpoints (e.g., DELETE /history)
# Leave unset for local demo mode; ALWAYS set in public production deployments.
ADMIN_TOKEN = os.getenv("MAILGUARD_ADMIN_TOKEN", "").strip()

MODEL_METRICS_PATH = Path(
    os.getenv("MAILGUARD_METRICS_PATH", str(BASE_DIR.parent / "ml" / "models" / "metrics.json"))
).resolve()

# Request limits (SRS 14.3 & 17.3)
MAX_SUBJECT_CHARS = 300
MAX_BODY_CHARS = 10_000
MAX_SENDER_CHARS = 320
MAX_HEADERS_CHARS = 8_000
MAX_REQUEST_BYTES = 64 * 1024  # 64 KB hard payload cap
RATE_LIMIT_PER_MINUTE = int(os.getenv("MAILGUARD_RATE_LIMIT_PER_MINUTE", "30"))
HISTORY_PAGE_SIZE = 20
MAX_HISTORY_PAGE_SIZE = 100
MAX_URLS = 20
PREVIEW_MAX_CHARS = 60
MAX_REASONS = 5

# Risk engine threshold (3-class probability calibration)
# In a 3-class classifier (safe / spam / phishing), random chance is 0.333.
# Regularised Logistic Regression probabilities for harmless emails with unseen
# wording often sit in the 0.48–0.58 range while still clearly leading spam and
# phishing. Setting the low-confidence escalation threshold to 0.45 escalates
# genuinely uncertain results to "suspicious" without mislabelling clear safe
# emails that have no URL warnings. Model confidence itself is never altered.
LOW_CONFIDENCE_THRESHOLD = 0.45

# URL heuristic rules (SRS 9.1 + Advanced URL Security Module)
STRONG_URL_FLAGS = frozenset({"ip_host", "at_symbol", "lookalike_brand", "punycode"})
WEAK_URL_FLAGS = frozenset(
    {
        "shortener",
        "many_subdomains",
        "no_https",
        "long_url",
        "suspicious_tld",
        "suspicious_pattern",
    }
)
LONG_URL_LENGTH = 100
MAX_SUBDOMAIN_LEVELS = 3

URL_SHORTENERS = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "adf.ly",
        "rb.gy",
        "cutt.ly",
        "shorturl.at",
        "tiny.cc",
    }
)

# Common brands checked for lookalike/impersonation heuristics (heuristic only).
KNOWN_BRANDS = (
    "paypal",
    "google",
    "microsoft",
    "apple",
    "amazon",
    "netflix",
    "facebook",
    "instagram",
    "whatsapp",
    "hdfc",
    "icici",
    "sbi",
    "axisbank",
    "samplebank",
    "demopay",
    "testmail",
    "mockcloud",
)

DISCLAIMER_TEXT = "Guidance only, not a guarantee."

RECOMMENDED_ACTIONS = {
    "high": "Do not click links or reply. Contact the organisation through its official channel.",
    "suspicious": "Treat with caution and verify the sender before acting.",
    "low": "No obvious threats found. Stay careful with unexpected requests.",
}

# Threat score weights (0–100 scale, kept strictly separate from model confidence).
THREAT_SCORE_BANDS = {
    "low": (0, 29),
    "suspicious": (30, 69),
    "high": (70, 100),
}
STRONG_URL_SCORE = 22
WEAK_URL_SCORE = 8
KEYWORD_CATEGORY_SCORES = {
    "credential": 12,
    "urgency": 8,
    "verification": 8,
    "promotional": 5,
}

# Sender reputation heuristics (static checks only — never invent auth outcomes)
SUSPICIOUS_TLDS = frozenset(
    {"xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "zip", "mov", "invalid", "test"}
)
FREE_EMAIL_DOMAINS = frozenset(
    {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "aol.com", "proton.me", "icloud.com"}
)
DISPOSABLE_EMAIL_DOMAINS = frozenset(
    {"mailinator.com", "guerrillamail.com", "10minutemail.com", "tempmail.com", "yopmail.com"}
)
