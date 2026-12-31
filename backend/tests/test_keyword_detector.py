"""Unit tests for categorised phishing and spam keyword detection."""
from services.keyword_detector import detect_keywords, keyword_list


def test_detects_phishing_credential_and_urgency_keywords():
    hits = detect_keywords(
        "Account locked",
        "Urgent: verify your password and OTP immediately or your account will be suspended.",
    )
    words = set(keyword_list(hits))
    assert "account locked" in words
    assert "urgent" in words
    assert "verify" in words
    assert "password" in words
    assert "otp" in words
    assert "suspended" in words


def test_detects_promotional_spam_keywords_and_percent_off():
    hits = detect_keywords(
        "70% off today only",
        "Congratulations! Buy now for extra cashback. Limited stock!",
    )
    words = set(keyword_list(hits))
    assert "70% off" in words
    assert "congratulations" in words
    assert "buy now" in words
    assert "cashback" in words
    assert "limited stock" in words


def test_clean_email_returns_no_suspicious_keywords():
    hits = detect_keywords(
        "Lab record submission",
        "Please submit your lab record on Friday before 4 PM.",
    )
    assert hits == []
