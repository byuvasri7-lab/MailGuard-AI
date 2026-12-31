"""Unit tests for Sender Reputation Analysis."""
from services.sender_analyzer import analyze_sender


def test_missing_sender_returns_unknown_without_inventing_auth():
    res = analyze_sender("", "", "Hello, team meeting tomorrow.")
    assert res["status"] == "unknown"
    assert res["email"] == "Unknown"
    assert res["domain"] == "Unknown"
    assert res["risk_level"] == "unknown"
    assert res["authentication"] == {"spf": "Unknown", "dkim": "Unknown", "dmarc": "Unknown"}


def test_valid_sender_with_passing_headers():
    res = analyze_sender(
        "Priya Sharma <priya@college.edu>",
        "Authentication-Results: mx.college.edu; spf=pass dkim=pass dmarc=pass",
        "",
    )
    assert res["status"] == "analyzed"
    assert res["valid"] is True
    assert res["domain"] == "college.edu"
    assert res["risk_level"] == "low"
    assert res["authentication"] == {"spf": "pass", "dkim": "pass", "dmarc": "pass"}


def test_display_name_brand_with_free_mail_and_suspicious_tld():
    res = analyze_sender("PayPal Support <alert9988@gmail.com>", "", "")
    assert "free_mail_with_brand_name" in res["flags"]
    assert "excessive_digits" in res["flags"]
    assert res["risk_level"] == "suspicious"


def test_display_name_email_mismatch_and_lookalike_domain():
    res = analyze_sender(
        "security@paypal.com <scam@paypal-verify-login.invalid>",
        "Authentication-Results: spf=fail dkim=fail dmarc=fail",
        "",
    )
    assert "display_name_email_mismatch" in res["flags"]
    assert "lookalike_brand_domain" in res["flags"]
    assert "spf_fail" in res["flags"]
    assert "dkim_fail" in res["flags"]
    assert "dmarc_fail" in res["flags"]
    assert res["risk_level"] == "high"


def test_invalid_email_format_flagged():
    res = analyze_sender("not-an-email", "", "")
    assert res["valid"] is False
    assert "invalid_email_format" in res["flags"]
    assert res["risk_level"] == "suspicious"
    assert res["authentication"]["spf"] == "Unknown"


def test_extracts_from_header_and_received_spf_from_body():
    body = (
        "From: Billing <billing@example.xyz>\n"
        "Received-SPF: softfail (domain does not designate sender)\n"
        "Please check your invoice."
    )
    res = analyze_sender("", "", body)
    assert res["email"] == "billing@example.xyz"
    assert res["authentication"]["spf"] == "softfail"
    assert res["authentication"]["dkim"] == "Unknown"
    assert "suspicious_tld" in res["flags"]
    assert "spf_softfail" in res["flags"]
