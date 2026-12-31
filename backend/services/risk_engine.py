"""Risk decision engine and plain-language explanation builder (SRS 9.2, 9.3, 14.6)."""
from __future__ import annotations

import config

FLAG_EXPLANATIONS = {
    "ip_host": "A link uses a numeric IP address instead of a website name.",
    "at_symbol": "A link contains an @ symbol, which can hide the real destination.",
    "lookalike_brand": "A link appears to imitate a known brand name.",
    "punycode": "A link uses encoded international characters (punycode) that can mimic lookalike domains.",
    "shortener": "A link uses a URL shortener that hides the final destination.",
    "many_subdomains": "A link has an unusually large number of subdomains.",
    "no_https": "A link uses plain HTTP instead of encrypted HTTPS.",
    "long_url": "A link is unusually long and may hide tracking or deceptive parameters.",
    "suspicious_tld": "A link uses a higher-risk or non-standard domain extension.",
    "suspicious_pattern": "A link contains suspicious structural or credential-harvesting patterns.",
    "unreadable": "A link could not be parsed cleanly and should be treated cautiously.",
}


def decide_risk(
    prediction: str,
    confidence: float,
    url_findings: list[dict],
    sender_reputation: dict | None = None,
) -> str:
    """Apply ordered risk rules from SRS 9.2 plus strong sender spoofing checks."""
    all_flags = {flag for item in url_findings for flag in item.get("flags", [])}
    has_strong_flag = bool(all_flags & config.STRONG_URL_FLAGS)
    has_weak_flag = bool(all_flags & config.WEAK_URL_FLAGS) or ("unreadable" in all_flags)
    sender_risk = (sender_reputation or {}).get("risk_level", "unknown")

    # Rule 1: Phishing prediction, strong URL warning, or high-risk sender spoofing -> high
    if prediction == "phishing" or has_strong_flag or sender_risk == "high":
        return "high"

    # Rule 2: Spam prediction, weak URL warning, suspicious sender, or low confidence -> suspicious
    if (
        prediction == "spam"
        or has_weak_flag
        or sender_risk == "suspicious"
        or confidence < config.LOW_CONFIDENCE_THRESHOLD
    ):
        return "suspicious"

    # Rule 3: Otherwise -> low
    return "low"


def compute_threat_score(
    prediction: str,
    confidence: float,
    url_findings: list[dict],
    keyword_findings: list[dict] | None = None,
    risk_level: str | None = None,
    sender_reputation: dict | None = None,
) -> int:
    """Compute a transparent 0–100 threat score separate from model confidence.

    Combines the ML prediction signal, static URL heuristic hits, categorised
    suspicious keyword hits, and optional sender reputation findings, then clamps
    into the matching risk band so the percentage always aligns with risk level.
    """
    keyword_findings = keyword_findings or []
    resolved_risk = risk_level or decide_risk(
        prediction,
        confidence,
        url_findings,
        sender_reputation=sender_reputation,
    )

    # 1. Base score from ML class & model probability (never alters confidence)
    if prediction == "phishing":
        score = 55.0 + (20.0 * confidence)
    elif prediction == "spam":
        score = 32.0 + (20.0 * confidence)
    else:
        score = 4.0 + (18.0 * (1.0 - confidence))

    # 2. URL heuristic contributions
    seen_flags: set[str] = set()
    for item in url_findings:
        for flag in item.get("flags", []):
            if flag in seen_flags:
                continue
            seen_flags.add(flag)
            if flag in config.STRONG_URL_FLAGS:
                score += config.STRONG_URL_SCORE
            elif flag in config.WEAK_URL_FLAGS or flag == "unreadable":
                score += config.WEAK_URL_SCORE

    # 3. Categorised keyword contributions (capped to avoid saturation)
    kw_score = 0.0
    for hit in keyword_findings:
        kw_score += config.KEYWORD_CATEGORY_SCORES.get(hit.get("category", ""), 0)
    score += min(kw_score, 25.0)

    # 4. Sender reputation contribution (0 when missing/unknown)
    score += float((sender_reputation or {}).get("score_adjustment", 0))

    low_bound, high_bound = config.THREAT_SCORE_BANDS.get(resolved_risk, (0, 100))
    return int(round(max(low_bound, min(high_bound, score))))


def build_reasons(
    prediction: str,
    confidence: float,
    url_findings: list[dict],
    top_terms: list[str],
    urls_truncated: bool = False,
    keyword_findings: list[dict] | None = None,
    sender_reputation: dict | None = None,
) -> list[str]:
    """Generate up to MAX_REASONS honest reasons from real rule hits and model signals."""
    reasons: list[str] = []
    keyword_findings = keyword_findings or []
    sender_reputation = sender_reputation or {}
    all_flags: list[str] = []
    for item in url_findings:
        for flag in item.get("flags", []):
            if flag not in all_flags:
                all_flags.append(flag)

    # Strong URL flags first
    for flag in all_flags:
        if flag in config.STRONG_URL_FLAGS and flag in FLAG_EXPLANATIONS:
            reasons.append(FLAG_EXPLANATIONS[flag])

    # Sender spoofing / auth-failure findings (only when flagged)
    if sender_reputation.get("risk_level") in ("high", "suspicious"):
        for s_reason in sender_reputation.get("reasons", [])[:2]:
            reasons.append(s_reason)

    # Suspicious keyword summary (only when threat signals exist)
    if keyword_findings and prediction in ("phishing", "spam"):
        sample_kws = ", ".join(f'"{k["keyword"]}"' for k in keyword_findings[:4])
        reasons.append(f"Detected suspicious keywords: {sample_kws}.")

    # Influential terms from the trained Logistic Regression model
    if top_terms and prediction in ("phishing", "spam"):
        quoted = ", ".join(f'"{t}"' for t in top_terms[:3])
        reasons.append(f"Words such as {quoted} raised the {prediction} score.")

    # Low confidence notice
    if confidence < config.LOW_CONFIDENCE_THRESHOLD:
        reasons.append("The model is unsure about this message.")

    # Weak URL flags
    for flag in all_flags:
        if flag not in config.STRONG_URL_FLAGS and flag in FLAG_EXPLANATIONS:
            reasons.append(FLAG_EXPLANATIONS[flag])

    if urls_truncated:
        reasons.append(f"More than {config.MAX_URLS} links were found; only the first {config.MAX_URLS} were checked.")

    if not reasons:
        reasons.append("No obvious threats found in the text or links.")

    return reasons[: config.MAX_REASONS]


def build_safety_recommendations(
    risk_level: str,
    url_findings: list[dict],
    keyword_findings: list[dict] | None = None,
) -> list[str]:
    """Return dynamic, plain-language safety recommendations by risk level and signals."""
    keyword_findings = keyword_findings or []
    categories = {hit.get("category") for hit in keyword_findings}
    flags = {flag for item in url_findings for flag in item.get("flags", [])}

    if risk_level == "high":
        tips = [
            "Do not click any links in this email.",
            "Never share passwords, PINs, card details, or OTPs over email.",
            "Do not open or download any unexpected attachments.",
            "Report this email as phishing and delete it.",
        ]
        if flags & config.STRONG_URL_FLAGS:
            tips.append("If you need to check your account, open the organisation's official website directly.")
        if "urgency" in categories:
            tips.append("Ignore urgent deadlines — scammers use pressure to rush mistakes.")
    elif risk_level == "suspicious":
        tips = [
            "Do not reply to this sender or subscribe to unexpected offers.",
            "Avoid clicking suspicious or unverified links.",
            "Report this email as spam if it is unwanted.",
            "Verify the sender's full email address after '@' before acting.",
        ]
        if "no_https" in flags or "shortener" in flags:
            tips.append("Check the full destination URL before trusting plain HTTP or shortened links.")
    else:
        tips = [
            "No suspicious activity was detected in this email.",
            "Continue using normal caution with unexpected requests or unfamiliar senders.",
        ]

    # Deduplicate while preserving order
    return list(dict.fromkeys(tips))


def recommended_action(risk_level: str) -> str:
    return config.RECOMMENDED_ACTIONS.get(risk_level, config.RECOMMENDED_ACTIONS["suspicious"])
