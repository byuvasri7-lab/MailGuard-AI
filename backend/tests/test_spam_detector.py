"""Unit tests for dedicated Spam Email Detection module."""
from services.spam_detector import analyze_spam


def test_legitimate_newsletter_not_auto_flagged_as_spam():
    res = analyze_spam(
        subject="Department newsletter",
        body="Upcoming seminar dates and a 10% student discount at the campus bookstore. Unsubscribe anytime.",
        ml_prediction="spam",
        ml_confidence=0.49,
    )
    assert res["is_spam"] is False
    assert res["classification"] == "not_spam"
    assert res["spam_risk_level"] == "low"


def test_unwanted_bulk_spam_detected_with_indicators():
    res = analyze_spam(
        subject="EARN $$$ FROM HOME!!!",
        body="CONGRATULATIONS!! You are our lucky winner! Claim your FREE laptop at 70% off! BUY NOW! Limited stock! Reply YES to subscribe.",
        ml_prediction="spam",
        ml_confidence=0.94,
    )
    assert res["is_spam"] is True
    assert res["classification"] == "spam"
    assert res["spam_risk_level"] == "medium"
    assert res["spam_score"] >= 60
    cats = {ind["category"] for ind in res["indicators"]}
    assert "misleading_offer" in cats
    assert "promotional_spam" in cats
    assert "bulk_message" in cats
    assert "excessive_ads" in cats


def test_phishing_is_not_classified_as_simple_spam():
    res = analyze_spam(
        subject="Account locked",
        body="Urgent: verify your password and OTP immediately.",
        ml_prediction="phishing",
        ml_confidence=0.88,
    )
    assert res["is_spam"] is False
    assert res["classification"] == "not_spam"


def test_clean_safe_email_has_low_spam_score():
    res = analyze_spam(
        subject="Team meeting reminder",
        body="Project review tomorrow at 10 AM in Room 204.",
        ml_prediction="safe",
        ml_confidence=0.79,
    )
    assert res["is_spam"] is False
    assert res["spam_score"] == 0
    assert res["spam_risk_level"] == "low"
