"""Unit tests for heuristic URL extraction and analysis (TC-23 to TC-31)."""
from services.url_analyzer import analyze_url, extract_urls


def test_ip_host_and_no_https():
    res = analyze_url("http://192.0.2.5/login")
    assert "ip_host" in res["flags"]
    assert "no_https" in res["flags"]


def test_at_symbol_and_ip_host():
    res = analyze_url("https://bank.example@198.51.100.7")
    assert "at_symbol" in res["flags"]
    assert "ip_host" in res["flags"]


def test_punycode():
    res = analyze_url("https://xn--exmple-cua.example")
    assert "punycode" in res["flags"]


def test_many_subdomains():
    res = analyze_url("https://a.b.c.d.example.com")
    assert "many_subdomains" in res["flags"]


def test_shortener():
    res = analyze_url("https://bit.ly/3xyz")
    assert "shortener" in res["flags"]


def test_long_url():
    res = analyze_url("https://example.com/" + "a" * 120)
    assert "long_url" in res["flags"]


def test_lookalike_brand():
    res = analyze_url("http://samplebank-secure-login.example.test/1234")
    assert "lookalike_brand" in res["flags"]
    assert "no_https" in res["flags"]


def test_trailing_punctuation_and_dedup():
    urls, truncated = extract_urls("", "Visit https://example.com. Again https://example.com!")
    assert urls == ["https://example.com"]
    assert truncated is False


def test_url_cap_at_20():
    body = " ".join(f"https://example.com/{i}" for i in range(25))
    urls, truncated = extract_urls("", body)
    assert len(urls) == 20
    assert truncated is True


def test_safe_url_classification_and_heuristic_disclosure():
    res = analyze_url("https://portal.example.edu/notices")
    assert res["risk_level"] == "safe"
    assert res["flags"] == []
    assert res["analysis_source"] == "heuristic"
    assert res["threat_intel_verified"] is False
    assert len(res["explanations"]) >= 1


def test_suspicious_tld_and_pattern():
    res = analyze_url("http://account-verify.example.xyz/login//redirect")
    assert "suspicious_tld" in res["flags"]
    assert "suspicious_pattern" in res["flags"]
    assert "no_https" in res["flags"]
    assert res["risk_level"] == "suspicious"


def test_digit_substitution_brand_impersonation_is_malicious():
    res = analyze_url("https://paypa1.example.com/secure")
    assert "lookalike_brand" in res["flags"]
    assert res["risk_level"] == "malicious"
    assert res["threat_intel_verified"] is False


def test_malformed_url_handled_gracefully():
    res = analyze_url("http://example.com:invalidport/path")
    assert "unreadable" in res["flags"]
    assert res["risk_level"] == "suspicious"
    assert res["analysis_source"] == "heuristic"


def test_legitimate_brand_subdomains_not_falsely_flagged():
    for legit in (
        "https://accounts.google.com/signin",
        "https://www.paypal.com/myaccount",
        "https://paypal.co.in/help",
    ):
        res = analyze_url(legit)
        assert "lookalike_brand" not in res["flags"]
        assert res["risk_level"] == "safe"
        assert res["uses_https"] is True
        assert "does not prove" in res["https_note"].lower()
        assert any("does not guarantee" in r.lower() for r in res["recommendations"])


def test_misleading_brand_subdomain_is_malicious_with_score_breakdown():
    res = analyze_url("https://paypal.com.evil-check.xyz/login")
    assert "lookalike_brand" in res["flags"]
    assert "suspicious_tld" in res["flags"]
    assert res["risk_level"] == "malicious"
    assert 70 <= res["risk_score"] <= 98
    assert len(res["score_breakdown"]) >= 2
    assert res["threat_intel_verified"] is False


def test_encoded_obfuscation_flagged():
    res = analyze_url("https://example.com/%6c%6f%67%69%6e")
    assert "encoded_obfuscation" in res["flags"]
    assert res["risk_level"] == "suspicious"
