"""API contract & security tests for MailGuard AI Flask backend."""
from pathlib import Path

from app import create_app


class FakeClassifier:
    def __init__(self, loaded=True, prediction="safe", confidence=0.88, terms=None):
        self._loaded = loaded
        self._prediction = prediction
        self._confidence = confidence
        self._terms = terms or []

    @property
    def is_loaded(self):
        return self._loaded

    def predict(self, subject, body):
        return self._prediction, self._confidence, self._terms


def _make_client(tmp_path: Path, classifier=None, rate_limit: int = 30):
    db_file = tmp_path / "test_mailguard.db"
    app = create_app(
        db_path=db_file,
        rate_limit_per_minute=rate_limit,
        classifier_override=classifier or FakeClassifier(),
    )
    app.config["TESTING"] = True
    return app.test_client()


def test_health_loaded(tmp_path):
    client = _make_client(tmp_path, FakeClassifier(loaded=True))
    res = client.get("/health")
    assert res.status_code == 200
    assert res.get_json() == {"status": "ok", "model_loaded": True}


def test_scan_model_unavailable_returns_503(tmp_path):
    client = _make_client(tmp_path, FakeClassifier(loaded=False))
    res = client.post("/scan", json={"subject": "Hi", "body": "Hello there"})
    assert res.status_code == 503
    assert res.get_json()["error"]["code"] == "MODEL_UNAVAILABLE"


def test_scan_validation_errors(tmp_path):
    client = _make_client(tmp_path)
    # Non-JSON
    assert client.post("/scan", data="plain").status_code == 415
    # Empty / whitespace body
    assert client.post("/scan", json={"subject": "Hi", "body": "   "}).status_code == 400
    # Body as number
    assert client.post("/scan", json={"subject": "Hi", "body": 12345}).status_code == 400
    # Subject too long (301)
    assert client.post("/scan", json={"subject": "a" * 301, "body": "ok"}).status_code == 413
    # Body too long (10001)
    assert client.post("/scan", json={"subject": "ok", "body": "a" * 10001}).status_code == 413


def test_scan_phishing_and_history_masks_body(tmp_path):
    clf = FakeClassifier(loaded=True, prediction="phishing", confidence=0.93, terms=["verify", "password"])
    client = _make_client(tmp_path, clf)
    secret_body = "User alice@example.com verify OTP 98765432 at http://192.0.2.10/verify?tok=secret"
    res = client.post("/scan", json={"subject": "Account alert", "body": secret_body})
    assert res.status_code == 200
    data = res.get_json()
    assert data["prediction"] == "phishing"
    assert data["risk_level"] == "high"
    assert data["confidence"] == 0.93
    assert data["disclaimer"] == "Guidance only, not a guarantee."
    assert data["urls"][0]["url"] == "http://192.0.2.10/verify"
    assert "ip_host" in data["urls"][0]["flags"]

    hist = client.get("/history?limit=20&offset=0").get_json()
    assert hist["total"] == 1
    item = hist["items"][0]
    assert "alice@example.com" not in item["preview"]
    assert "98765432" not in item["preview"]
    assert "tok=secret" not in str(item["urls"])


def test_history_pagination_bounds(tmp_path):
    client = _make_client(tmp_path)
    assert client.get("/history?limit=0").status_code == 400
    assert client.get("/history?limit=101").status_code == 400
    res = client.get("/history?limit=20&offset=50")
    assert res.status_code == 200
    assert res.get_json() == {"items": [], "total": 0}


def test_rate_limit_returns_429(tmp_path):
    client = _make_client(tmp_path, rate_limit=2)
    assert client.post("/scan", json={"subject": "", "body": "One"}).status_code == 200
    assert client.post("/scan", json={"subject": "", "body": "Two"}).status_code == 200
    third = client.post("/scan", json={"subject": "", "body": "Three"})
    assert third.status_code == 429
    assert third.get_json()["error"]["code"] == "RATE_LIMITED"


def test_scan_returns_threat_intelligence_fields_for_all_categories(tmp_path):
    safe_client = _make_client(tmp_path / "safe", FakeClassifier(True, "safe", 0.79, []))
    s_data = safe_client.post(
        "/scan",
        json={"subject": "Meeting reminder", "body": "Team meeting tomorrow at 10 AM."},
    ).get_json()
    assert s_data["prediction"] == "safe"
    assert s_data["risk_level"] == "low"
    assert 0 <= s_data["threat_score"] <= 29
    assert s_data["risk_percentage"] == s_data["threat_score"]
    assert s_data["suspicious_keywords"] == []
    assert len(s_data["safety_recommendations"]) >= 1

    spam_client = _make_client(tmp_path / "spam", FakeClassifier(True, "spam", 0.84, ["cashback"]))
    sp_data = spam_client.post(
        "/scan",
        json={"subject": "70% off today only", "body": "Buy now for cashback at http://deals.example.com/12"},
    ).get_json()
    assert sp_data["prediction"] == "spam"
    assert sp_data["risk_level"] == "suspicious"
    assert 30 <= sp_data["threat_score"] <= 69
    assert "cashback" in sp_data["suspicious_keywords"]
    assert "no_https" in sp_data["urls"][0]["flags"]

    phish_client = _make_client(tmp_path / "phish", FakeClassifier(True, "phishing", 0.83, ["verify"]))
    p_data = phish_client.post(
        "/scan",
        json={"subject": "Account locked", "body": "Urgent: verify OTP and password at http://192.0.2.10/verify"},
    ).get_json()
    assert p_data["prediction"] == "phishing"
    assert p_data["risk_level"] == "high"
    assert 70 <= p_data["threat_score"] <= 100
    assert "otp" in p_data["suspicious_keywords"]
    assert "password" in p_data["suspicious_keywords"]
    assert "ip_host" in p_data["urls"][0]["flags"]


def test_scan_sender_reputation_valid_suspicious_and_missing(tmp_path):
    # Missing sender -> Unknown, harmless email stays low risk
    client = _make_client(tmp_path / "s1", FakeClassifier(True, "safe", 0.80, []))
    missing = client.post(
        "/scan",
        json={"subject": "Team meeting", "body": "Reminder about tomorrow's meeting."},
    ).get_json()
    assert missing["sender_reputation"]["status"] == "unknown"
    assert missing["sender_reputation"]["authentication"]["spf"] == "Unknown"
    assert missing["risk_level"] == "low"

    # Valid sender + pass headers -> low risk
    valid = client.post(
        "/scan",
        json={
            "subject": "Team meeting",
            "body": "Reminder about tomorrow's meeting.",
            "sender": "Priya <priya@college.edu>",
            "headers": "Authentication-Results: spf=pass dkim=pass dmarc=pass",
        },
    ).get_json()
    assert valid["sender_reputation"]["valid"] is True
    assert valid["sender_reputation"]["risk_level"] == "low"
    assert valid["risk_level"] == "low"

    # Spoofed sender + fail headers -> escalates to high risk
    spoof = client.post(
        "/scan",
        json={
            "subject": "Account notice",
            "body": "Please review your recent account update.",
            "sender": "SampleBank <alert@samplebank-login.invalid>",
            "headers": "Authentication-Results: spf=fail dkim=fail dmarc=fail",
        },
    ).get_json()
    assert spoof["sender_reputation"]["risk_level"] == "high"
    assert spoof["risk_level"] == "high"
    assert 70 <= spoof["threat_score"] <= 100


def test_stats_computes_real_threat_percentage_and_persists_sender_score(tmp_path):
    client = _make_client(tmp_path / "dash", FakeClassifier(True, "safe", 0.80, []))
    # Empty state: never fabricate stats
    empty_stats = client.get("/stats").get_json()
    assert empty_stats["total"] == 0
    assert empty_stats["threat_detection_percentage"] == 0.0
    assert empty_stats["average_threat_score"] is None

    # Save 1 safe scan with valid sender
    client.post(
        "/scan",
        json={
            "subject": "Meeting",
            "body": "Tomorrow at 10 AM.",
            "sender": "priya@college.edu",
        },
    )
    # Save 1 high-risk scan via spoofed sender
    client.post(
        "/scan",
        json={
            "subject": "Alert",
            "body": "Verify account.",
            "sender": "PayPal <evil@paypal-login.invalid>",
            "headers": "Authentication-Results: spf=fail dkim=fail dmarc=fail",
        },
    )

    stats = client.get("/stats").get_json()
    assert stats["total"] == 2
    assert stats["safe"] == 2  # ML prediction stayed 'safe' on both
    assert stats["threat_detection_percentage"] == 0.0
    assert isinstance(stats["average_threat_score"], float)

    hist = client.get("/history?limit=10&offset=0").get_json()
    assert hist["total"] == 2
    assert any(item["sender"] != "Unknown" and isinstance(item["threat_score"], int) for item in hist["items"])


def test_standalone_scan_url_endpoint_and_history_persistence(tmp_path):
    client = _make_client(tmp_path / "urlscan")
    # Invalid URL rejected
    bad = client.post("/scan-url", json={"url": "not a url"})
    assert bad.status_code == 400
    assert bad.get_json()["error"]["code"] == "INVALID_URL"

    # Safe URL
    safe = client.post("/scan-url", json={"url": "https://portal.example.edu/notices"}).get_json()
    assert safe["prediction"] == "safe"
    assert safe["risk_level"] == "low"
    assert safe["threat_intel_verified"] is False
    assert safe["analysis_source"] == "heuristic"

    # Suspicious URL
    susp = client.post("/scan-url", json={"url": "http://bit.ly/deal123"}).get_json()
    assert susp["prediction"] == "spam"
    assert susp["risk_level"] == "suspicious"
    assert "shortener" in susp["flags"]

    # Phishing / Malicious URL
    phish = client.post("/scan-url", json={"url": "http://192.0.2.10/verify"}).get_json()
    assert phish["prediction"] == "phishing"
    assert phish["risk_level"] == "high"
    assert "ip_host" in phish["flags"]
    assert 70 <= phish["threat_score"] <= 100

    # Saved to existing scan_history
    hist = client.get("/history?limit=10&offset=0").get_json()
    assert hist["total"] == 3
    assert all(item["sender"] == "URL Scanner" for item in hist["items"])

    # /stats distinguishes real email_scans vs url_scans
    st = client.get("/stats").get_json()
    assert st["total"] == 3
    assert st["url_scans"] == 3
    assert st["email_scans"] == 0


def test_spam_separation_from_legit_promo_suspicious_and_phishing(tmp_path):
    # Borderline legit newsletter with mild promo word stays Safe (Low Risk)
    promo_client = _make_client(tmp_path / "promo", FakeClassifier(True, "spam", 0.49, ["discount"]))
    legit = promo_client.post(
        "/scan",
        json={
            "subject": "Department newsletter",
            "body": "Seminar dates and 10% student discount at the bookstore. Unsubscribe anytime.",
        },
    ).get_json()
    assert legit["prediction"] == "safe"
    assert legit["risk_level"] == "low"
    assert legit["spam_analysis"]["is_spam"] is False

    # Clear bulk spam stays Spam with spam_analysis indicators
    spam_client = _make_client(tmp_path / "spam2", FakeClassifier(True, "spam", 0.92, ["winner"]))
    spam = spam_client.post(
        "/scan",
        json={
            "subject": "EARN $$$ NOW!!!",
            "body": "CONGRATULATIONS! Claim your FREE voucher at 70% off! BUY NOW! Reply YES to subscribe.",
        },
    ).get_json()
    assert spam["prediction"] == "spam"
    assert spam["spam_analysis"]["is_spam"] is True
    assert spam["spam_analysis"]["spam_score"] >= 50


def test_scan_history_search_type_risk_filters_and_clear(tmp_path):
    client = _make_client(tmp_path / "histmod", FakeClassifier(True, "safe", 0.80, []))
    # Seed 1 safe email, 1 suspicious email (via sender), and 1 phishing URL
    client.post(
        "/scan",
        json={"subject": "Quarterly report", "body": "Attached is the project report."},
    )
    client.post(
        "/scan",
        json={
            "subject": "Notice",
            "body": "Please check your account update.",
            "sender": "PayPal Support <alert@gmail.com>",
        },
    )
    client.post("/scan-url", json={"url": "http://192.0.2.10/verify"})

    # Filter by scan_type
    emails = client.get("/history?scan_type=email").get_json()
    urls = client.get("/history?scan_type=url").get_json()
    assert emails["total"] == 2
    assert urls["total"] == 1
    assert urls["items"][0]["scan_type"] == "url"

    # Filter by risk_level=suspicious
    susp = client.get("/history?risk_level=suspicious").get_json()
    assert susp["total"] == 1
    assert susp["items"][0]["subject"] == "Notice"

    # Search by keyword/URL
    search_res = client.get("/history?q=quarterly").get_json()
    assert search_res["total"] == 1
    assert "Quarterly" in search_res["items"][0]["subject"]

    # Clear all history
    cleared = client.delete("/history")
    assert cleared.status_code == 200
    assert cleared.get_json()["deleted"] == 3
    assert client.get("/history").get_json()["total"] == 0
    assert client.get("/stats").get_json()["total"] == 0


def test_export_csv_and_pdf_reports(tmp_path):
    client = _make_client(tmp_path / "export", FakeClassifier(True, "phishing", 0.85, ["verify"]))
    email_res = client.post(
        "/scan",
        json={
            "subject": "Account locked",
            "body": "Urgent: verify password at http://192.0.2.10/verify",
            "sender": "fake@samplebank-login.invalid",
        },
    ).get_json()
    url_res = client.post("/scan-url", json={"url": "http://bit.ly/deal123"}).get_json()

    # CSV export
    csv_resp = client.get("/export/csv")
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.content_type
    csv_text = csv_resp.get_data(as_text=True)
    assert "scan_type,subject_or_url" in csv_text
    assert "Account locked" in csv_text
    assert "bit.ly/deal123" in csv_text

    # Email PDF export
    email_pdf = client.get(f"/export/pdf/{email_res['id']}")
    assert email_pdf.status_code == 200
    assert email_pdf.content_type == "application/pdf"
    assert email_pdf.data.startswith(b"%PDF-1.4")
    assert b"MailGuard AI" in email_pdf.data
    assert b"Email Security Report" in email_pdf.data

    # URL PDF export
    url_pdf = client.get(f"/export/pdf/{url_res['id']}")
    assert url_pdf.status_code == 200
    assert url_pdf.content_type == "application/pdf"
    assert url_pdf.data.startswith(b"%PDF-1.4")
    assert b"URL Security Report" in url_pdf.data

    # Missing ID returns 404
    assert client.get("/export/pdf/99999").status_code == 404


def test_monitor_status_event_bus_and_admin_token(tmp_path, monkeypatch):
    import config as app_config

    client = _make_client(tmp_path / "mon", FakeClassifier(True, "safe", 0.80, []))
    bus = client.application.config["EVENT_BUS"]
    sub = bus.subscribe()

    # Performing a scan publishes a real event on the bus
    resp = client.post("/scan", json={"subject": "Hello", "body": "Meeting at 3 PM."})
    assert resp.status_code == 200
    msg = sub.get_nowait()
    assert '"event": "scan"' in msg
    assert '"scan_type": "email"' in msg
    bus.unsubscribe(sub)

    # /monitor/status returns real metrics
    mon = client.get("/monitor/status").get_json()
    assert mon["status"] == "ok"
    assert mon["database_ok"] is True
    assert mon["model_loaded"] is True
    assert mon["uptime_seconds"] >= 0
    assert mon["scans_last_hour"] == 1
    assert mon["admin_protection_enabled"] is False

    # When MAILGUARD_ADMIN_TOKEN is set, DELETE /history requires it
    monkeypatch.setattr(app_config, "ADMIN_TOKEN", "test-secret-token")
    assert client.delete("/history").status_code == 401
    assert client.delete("/history", headers={"X-Admin-Token": "wrong"}).status_code == 401
    ok = client.delete("/history", headers={"X-Admin-Token": "test-secret-token"})
    assert ok.status_code == 200
    assert ok.get_json()["deleted"] == 1
