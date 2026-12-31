"""Unit tests for risk decision engine and masking utilities."""
from services.masking import make_preview, mask_text, mask_url
from services.risk_engine import (
    build_reasons,
    build_safety_recommendations,
    compute_threat_score,
    decide_risk,
)


def test_high_risk_on_phishing_or_strong_flag():
    assert decide_risk("phishing", 0.90, []) == "high"
    assert decide_risk("safe", 0.95, [{"url": "http://192.0.2.1/x", "flags": ["ip_host"]}]) == "high"
    assert decide_risk("safe", 0.95, [{"url": "https://a@b.com", "flags": ["at_symbol"]}]) == "high"


def test_suspicious_on_spam_weak_flag_or_low_confidence():
    assert decide_risk("spam", 0.85, []) == "suspicious"
    assert decide_risk("safe", 0.90, [{"url": "http://example.com", "flags": ["no_https"]}]) == "suspicious"
    # Genuinely uncertain 3-class prediction (< 0.45) still escalates to suspicious
    assert decide_risk("safe", 0.40, []) == "suspicious"


def test_low_risk_on_safe_adequate_confidence_no_flags():
    assert decide_risk("safe", 0.85, []) == "low"
    # Clear 3-class safe prediction without URL warnings stays low risk
    assert decide_risk("safe", 0.58, []) == "low"
    assert decide_risk("safe", 0.49, []) == "low"


def test_build_reasons_no_warnings():
    reasons = build_reasons("safe", 0.90, [], [])
    assert reasons == ["No obvious threats found in the text or links."]


def test_masking_hides_email_long_numbers_and_query():
    masked = mask_text("Contact alice.smith@example.com with OTP 12345678")
    assert "alice.smith@example.com" not in masked
    assert "12345678" not in masked
    assert mask_url("https://example.com/reset?token=secret#top") == "https://example.com/reset"


def test_preview_is_truncated():
    preview = make_preview("a " * 80)
    assert len(preview) <= 63
    assert preview.endswith("...")


def test_threat_score_bands_for_all_three_classes():
    safe_score = compute_threat_score("safe", 0.80, [], [])
    spam_score = compute_threat_score(
        "spam",
        0.84,
        [{"url": "http://deals.example.com", "flags": ["no_https"]}],
        [{"keyword": "cashback", "category": "promotional"}],
    )
    phish_score = compute_threat_score(
        "phishing",
        0.85,
        [{"url": "http://192.0.2.10/verify", "flags": ["ip_host", "no_https"]}],
        [{"keyword": "password", "category": "credential"}, {"keyword": "urgent", "category": "urgency"}],
    )
    assert 0 <= safe_score <= 29
    assert 30 <= spam_score <= 69
    assert 70 <= phish_score <= 100
    assert safe_score < spam_score < phish_score


def test_safety_recommendations_tailored_to_threats():
    low_tips = " ".join(build_safety_recommendations("low", [], [])).lower()
    assert "no suspicious activity" in low_tips
    assert "normal caution" in low_tips

    spam_tips = " ".join(
        build_safety_recommendations(
            "suspicious",
            [{"url": "http://deals.example.com", "flags": ["no_https"]}],
            [{"keyword": "cashback", "category": "promotional"}],
        )
    ).lower()
    assert "do not reply" in spam_tips
    assert "suspicious" in spam_tips and "links" in spam_tips
    assert "report this email as spam" in spam_tips

    phish_tips = " ".join(
        build_safety_recommendations(
            "high",
            [{"url": "http://192.0.2.10/verify", "flags": ["ip_host"]}],
            [{"keyword": "otp", "category": "credential"}],
        )
    ).lower()
    assert "do not click" in phish_tips
    assert "otp" in phish_tips and "passwords" in phish_tips
    assert "attachments" in phish_tips
    assert "report this email as phishing" in phish_tips
