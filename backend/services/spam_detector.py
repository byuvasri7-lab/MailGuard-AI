"""Dedicated Spam Email Detection module for MailGuard AI.

Separates genuine unwanted bulk/promotional spam from:
- Legitimate newsletters or order receipts with mild discounts (NOT auto-spam).
- Suspicious emails (medium risk due to sender/URL/uncertainty signals).
- Phishing emails (high risk credential/account theft).
"""
from __future__ import annotations

import re

MISLEADING_OFFER_PATTERNS: tuple[str, ...] = (
    "lucky winner",
    "you won",
    "you have won",
    "free gift",
    "free laptop",
    "free smartphone",
    "claim your",
    "earn money",
    "earn big",
    "no experience needed",
    "work from home",
    "guaranteed income",
    "act fast",
    "risk-free",
    "100% free",
)

PROMO_PRESSURE_PATTERNS: tuple[str, ...] = (
    "buy now",
    "order now",
    "limited stock",
    "cheapest",
    "cashback",
    "exclusive deal",
    "hurry",
    "shop now",
    "today only",
    "mega sale",
    "flash sale",
)

BULK_UNWANTED_PATTERNS: tuple[str, ...] = (
    "reply yes",
    "to subscribe",
    "bulk offer",
    "forward to",
    "special promotion",
)

_PERCENT_OFF_RE = re.compile(r"\b(\d{1,2})%\s*off\b", re.IGNORECASE)
_EXCLAMATION_BURST_RE = re.compile(r"!{2,}")
_CURRENCY_BAIT_RE = re.compile(r"(?:\${2,}|₹{2,}|€{2,}|£{2,})")
_ALL_CAPS_WORD_RE = re.compile(r"\b[A-Z]{4,}\b")

# Common acronyms that should not count as ALL-CAPS shouting
_ALLOWED_CAPS = frozenset({"HTTP", "HTTPS", "HTML", "JSON", "TEAM", "ROOM", "NOTE", "AMPM"})


def _find_phrases(text_lower: str, phrases: tuple[str, ...]) -> list[str]:
    return [p for p in phrases if p in text_lower]


def analyze_spam(
    subject: str,
    body: str,
    ml_prediction: str,
    ml_confidence: float,
    url_findings: list[dict] | None = None,
    sender_reputation: dict | None = None,
) -> dict:
    """Evaluate spam-specific signals separately from suspicious & phishing threats."""
    combined = f"{subject or ''}\n{body or ''}"
    lower = combined.lower()
    url_findings = url_findings or []
    sender_reputation = sender_reputation or {}

    indicators: list[dict] = []
    reasons: list[str] = []
    score = 0

    # 1. Misleading offers
    misleading = _find_phrases(lower, MISLEADING_OFFER_PATTERNS)
    if misleading:
        indicators.append({"category": "misleading_offer", "matches": misleading[:5]})
        reasons.append(f"Contains misleading or too-good-to-be-true offer wording ({', '.join(misleading[:3])}).")
        score += min(35, 18 + (len(misleading) - 1) * 8)

    # 2. High-pressure promotional wording
    promo = _find_phrases(lower, PROMO_PRESSURE_PATTERNS)
    pct_matches = [int(m) for m in _PERCENT_OFF_RE.findall(combined)]
    if pct_matches:
        high_discounts = [f"{p}% off" for p in pct_matches if p >= 40]
        if high_discounts:
            promo.extend(high_discounts)
    if promo:
        dedup_promo = list(dict.fromkeys(promo))
        indicators.append({"category": "promotional_spam", "matches": dedup_promo[:5]})
        reasons.append(f"Contains aggressive promotional wording ({', '.join(dedup_promo[:3])}).")
        score += min(30, 12 + (len(dedup_promo) - 1) * 7)

    # 3. Unwanted bulk signals (unsubscribe alone is NOT flagged as spam!)
    bulk = _find_phrases(lower, BULK_UNWANTED_PATTERNS)
    if bulk:
        indicators.append({"category": "bulk_message", "matches": bulk[:4]})
        reasons.append(f"Matches unwanted bulk subscription patterns ({', '.join(bulk[:2])}).")
        score += 18

    # 4. Excessive advertising formatting (exclamation bursts, currency bait, ALL-CAPS)
    exclamations = len(_EXCLAMATION_BURST_RE.findall(combined))
    total_exclam = combined.count("!")
    if exclamations >= 1 or total_exclam >= 4:
        indicators.append({"category": "excessive_ads", "matches": ["multiple exclamation marks"]})
        reasons.append("Uses excessive exclamation marks typical of bulk advertisements.")
        score += 12

    if _CURRENCY_BAIT_RE.search(combined):
        indicators.append({"category": "currency_bait", "matches": ["repeated currency symbols"]})
        reasons.append("Contains repeated currency symbols commonly used in spam offers.")
        score += 12

    caps_words = [w for w in _ALL_CAPS_WORD_RE.findall(combined) if w not in _ALLOWED_CAPS]
    if len(caps_words) >= 3:
        indicators.append({"category": "caps_shouting", "matches": caps_words[:4]})
        reasons.append("Uses multiple ALL-CAPS words to grab attention like promotional spam.")
        score += 10

    # Combine with ML spam probability ONLY when not already phishing
    if ml_prediction == "spam":
        score += int(round(ml_confidence * 45))

    spam_score = max(0, min(100, score))

    has_strong_threat = (
        ml_prediction == "phishing"
        or sender_reputation.get("risk_level") == "high"
        or any(u.get("risk_level") == "malicious" for u in url_findings)
    )

    # Never label a phishing email as simple spam; avoid auto-flagging mild legit promos
    if has_strong_threat:
        is_spam = False
        classification = "not_spam"
        spam_risk = "low"
    elif ml_prediction == "spam" and (ml_confidence >= 0.55 or spam_score >= 45):
        is_spam = True
        classification = "spam"
        spam_risk = "medium" if spam_score >= 50 else "low"
    elif spam_score >= 55:
        is_spam = True
        classification = "spam"
        spam_risk = "medium"
    else:
        is_spam = False
        classification = "not_spam"
        spam_risk = "low"

    if not reasons:
        if ml_prediction == "spam" and not is_spam:
            reasons.append("Contains mild promotional wording, which alone does not confirm spam.")
        else:
            reasons.append("No strong promotional spam, bulk-mail, or misleading offer patterns detected.")

    return {
        "is_spam": is_spam,
        "classification": classification,
        "spam_score": spam_score,
        "spam_risk_level": spam_risk,
        "indicators": indicators,
        "reasons": reasons,
    }
