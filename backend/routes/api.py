"""Flask REST API routes for MailGuard AI (SRS 6.6 - 6.10)."""
from __future__ import annotations

import hmac
import json
import queue
import time
from datetime import datetime, timedelta, timezone

from flask import Blueprint, Response, current_app, jsonify, request, stream_with_context

import config
from database import history_repository
from services.keyword_detector import detect_keywords, keyword_list
from services.masking import make_preview, mask_text, mask_url
from services.report_exporter import build_history_csv, build_scan_pdf
from services.risk_engine import (
    build_reasons,
    build_safety_recommendations,
    compute_threat_score,
    decide_risk,
    recommended_action,
)
from services.sender_analyzer import analyze_sender
from services.spam_detector import analyze_spam
from services.url_analyzer import analyze_url, analyze_urls
from services.validator import ValidationError, validate_page, validate_scan_full

api_bp = Blueprint("api", __name__)


def _error_response(code: str, message: str, status_code: int):
    return jsonify({"error": {"code": code, "message": message}}), status_code


@api_bp.get("/health")
def health():
    classifier = current_app.config["CLASSIFIER"]
    return jsonify({"status": "ok", "model_loaded": bool(classifier.is_loaded)}), 200


@api_bp.post("/scan")
def scan():
    limiter = current_app.config["RATE_LIMITER"]
    client_ip = request.remote_addr or "unknown"
    if not limiter.allow(client_ip):
        return _error_response(
            "RATE_LIMITED",
            "Too many scan requests. Please wait a minute and try again.",
            429,
        )

    if not request.is_json:
        return _error_response(
            "BAD_CONTENT_TYPE",
            "Content-Type must be application/json.",
            415,
        )

    payload = request.get_json(silent=True)
    if payload is None:
        return _error_response("INVALID_REQUEST", "Malformed JSON body.", 400)

    try:
        subject, body, sender, headers = validate_scan_full(payload)
    except ValidationError as exc:
        return _error_response(exc.code, exc.message, exc.status_code)

    classifier = current_app.config["CLASSIFIER"]
    if not classifier.is_loaded:
        return _error_response(
            "MODEL_UNAVAILABLE",
            "Classification model is not loaded on the server.",
            503,
        )

    # Never log email body or raw subject (SR-04)
    prediction, confidence, top_terms = classifier.predict(subject, body)
    url_findings, urls_truncated = analyze_urls(subject, body)
    keyword_findings = detect_keywords(subject, body)
    suspicious_keywords = keyword_list(keyword_findings)
    sender_reputation = analyze_sender(sender_input=sender, headers_text=headers, body_text=body)
    spam_analysis = analyze_spam(
        subject=subject,
        body=body,
        ml_prediction=prediction,
        ml_confidence=confidence,
        url_findings=url_findings,
        sender_reputation=sender_reputation,
    )

    # Prevent borderline legitimate promotional emails from being auto-flagged as Spam
    effective_prediction = prediction
    if (
        prediction == "spam"
        and not spam_analysis["is_spam"]
        and sender_reputation.get("risk_level") in ("unknown", "low")
        and not any(u.get("flags") for u in url_findings)
    ):
        effective_prediction = "safe"

    risk_level = decide_risk(
        effective_prediction,
        confidence,
        url_findings,
        sender_reputation=sender_reputation,
    )
    threat_score = compute_threat_score(
        effective_prediction,
        confidence,
        url_findings,
        keyword_findings=keyword_findings,
        risk_level=risk_level,
        sender_reputation=sender_reputation,
    )
    reasons = build_reasons(
        effective_prediction,
        confidence,
        url_findings,
        top_terms,
        urls_truncated,
        keyword_findings=keyword_findings,
        sender_reputation=sender_reputation,
    )
    if effective_prediction == "spam" and spam_analysis["indicators"]:
        for sr in spam_analysis["reasons"]:
            if sr not in reasons and len(reasons) < config.MAX_REASONS:
                reasons.append(sr)
    if prediction == "spam" and effective_prediction == "safe":
        reasons = ["No obvious threats found; mild promotional wording alone was not treated as spam."]
    advice = recommended_action(risk_level)
    safety_recommendations = build_safety_recommendations(
        risk_level,
        url_findings,
        keyword_findings=keyword_findings,
    )
    created_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    # Mask sensitive details before storing in scan_history (DR-01, DR-02)
    masked_subject = mask_text(subject)
    masked_preview = make_preview(body)
    stored_urls = [
        {
            "url": mask_url(item["url"]),
            "flags": item["flags"],
            "risk_level": item.get("risk_level", "safe"),
            "explanations": item.get("explanations", []),
            "analysis_source": item.get("analysis_source", "heuristic"),
            "threat_intel_verified": bool(item.get("threat_intel_verified", False)),
        }
        for item in url_findings
    ]

    db_path = current_app.config["DB_PATH"]
    scan_id = history_repository.add_scan(
        db_path,
        subject=masked_subject,
        preview=masked_preview,
        prediction=effective_prediction,
        risk_level=risk_level,
        confidence=confidence,
        reasons=reasons,
        urls=stored_urls,
        created_at=created_at,
        sender=sender_reputation.get("masked_email", "Unknown"),
        threat_score=threat_score,
    )

    response_body = {
        "id": scan_id,
        "prediction": effective_prediction,
        "risk_level": risk_level,
        "confidence": confidence,
        "threat_score": threat_score,
        "risk_percentage": threat_score,
        "suspicious_keywords": suspicious_keywords,
        "keyword_findings": keyword_findings,
        "reasons": reasons,
        "urls": stored_urls,
        "urls_truncated": urls_truncated,
        "recommended_action": advice,
        "safety_recommendations": safety_recommendations,
        "disclaimer": config.DISCLAIMER_TEXT,
        "sender_reputation": sender_reputation,
        "spam_analysis": spam_analysis,
        "created_at": created_at,
    }
    bus = current_app.config.get("EVENT_BUS")
    if bus is not None:
        bus.publish(
            "scan",
            {
                "id": scan_id,
                "scan_type": "email",
                "subject": masked_subject or "(No subject)",
                "prediction": effective_prediction,
                "risk_level": risk_level,
                "threat_score": threat_score,
                "created_at": created_at,
            },
        )
    return jsonify(response_body), 200


@api_bp.post("/scan-url")
def scan_url():
    """Standalone heuristic URL scanner (never fetches or opens the URL)."""
    limiter = current_app.config["RATE_LIMITER"]
    client_ip = request.remote_addr or "unknown"
    if not limiter.allow(client_ip):
        return _error_response(
            "RATE_LIMITED",
            "Too many scan requests. Please wait a minute and try again.",
            429,
        )

    if not request.is_json:
        return _error_response(
            "BAD_CONTENT_TYPE",
            "Content-Type must be application/json.",
            415,
        )

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return _error_response("INVALID_REQUEST", "Request body must be a JSON object.", 400)

    raw_url = payload.get("url")
    if not isinstance(raw_url, str) or not raw_url.strip():
        return _error_response("INVALID_URL", "Please enter a website URL to scan.", 400)

    url_text = raw_url.strip()
    if len(url_text) > 2048:
        return _error_response("TOO_LARGE", "URL exceeds maximum allowed length (2048 characters).", 413)

    if " " in url_text or "." not in url_text:
        return _error_response(
            "INVALID_URL",
            "Please enter a valid website URL (for example, https://example.com).",
            400,
        )

    # Normalize bare domains like example.com -> https://example.com ONLY if no scheme
    target_url = url_text if "://" in url_text else f"http://{url_text}"
    finding = analyze_url(target_url)
    url_risk = finding.get("risk_level", "safe")
    flags = finding.get("flags", [])

    if "unreadable" in flags and len(flags) == 1:
        return _error_response("INVALID_URL", "The URL format could not be parsed cleanly.", 400)

    # Map URL risk to MailGuard's 3 standard classes using URL analyzer's score breakdown
    threat_score = int(finding.get("risk_score", 8))
    recommendations = list(finding.get("recommendations", []))
    if url_risk == "malicious":
        prediction = "phishing"
        risk_level = "high"
        advice = recommendations[0] if recommendations else "Do not open this link or enter personal details."
    elif url_risk == "suspicious":
        prediction = "spam"
        risk_level = "suspicious"
        advice = recommendations[0] if recommendations else "Proceed with caution and verify the domain."
    else:
        prediction = "safe"
        risk_level = "low"
        advice = recommendations[0] if recommendations else "No obvious heuristic threats found. Stay cautious."

    reasons = finding.get("explanations", [])
    masked_display = mask_url(url_text)
    stored_finding = {
        "url": masked_display,
        "flags": flags,
        "risk_level": url_risk,
        "explanations": reasons,
        "analysis_source": "heuristic",
        "threat_intel_verified": False,
    }
    created_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    db_path = current_app.config["DB_PATH"]
    scan_id = history_repository.add_scan(
        db_path,
        subject=f"URL Scan: {masked_display[:80]}",
        preview=make_preview(masked_display),
        prediction=prediction,
        risk_level=risk_level,
        confidence=None,
        reasons=reasons,
        urls=[stored_finding],
        created_at=created_at,
        sender="URL Scanner",
        threat_score=threat_score,
    )

    bus = current_app.config.get("EVENT_BUS")
    if bus is not None:
        bus.publish(
            "scan",
            {
                "id": scan_id,
                "scan_type": "url",
                "subject": f"URL Scan: {masked_display[:80]}",
                "prediction": prediction,
                "risk_level": risk_level,
                "threat_score": threat_score,
                "created_at": created_at,
            },
        )

    return jsonify(
        {
            "id": scan_id,
            "url": masked_display,
            "uses_https": bool(finding.get("uses_https", False)),
            "https_note": finding.get("https_note", ""),
            "prediction": prediction,
            "risk_level": risk_level,
            "url_risk_level": url_risk,
            "threat_score": threat_score,
            "risk_percentage": threat_score,
            "model_confidence": None,
            "score_breakdown": finding.get("score_breakdown", []),
            "flags": flags,
            "reasons": reasons,
            "urls": [stored_finding],
            "recommended_action": advice,
            "recommendations": recommendations,
            "analysis_source": "heuristic",
            "threat_intel_verified": False,
            "disclaimer": (
                "Static heuristic check only — not verified by a live threat-intelligence source. "
                "A Low Risk result does not guarantee a website is safe."
            ),
            "created_at": created_at,
        }
    ), 200


@api_bp.get("/history")
def history():
    try:
        limit, offset, prediction = validate_page(
            request.args.get("limit"),
            request.args.get("offset"),
            request.args.get("prediction"),
        )
    except ValidationError as exc:
        return _error_response(exc.code, exc.message, exc.status_code)

    risk_raw = (request.args.get("risk_level") or "").strip().lower()
    risk_level = None
    if risk_raw:
        if risk_raw not in ("low", "suspicious", "high"):
            return _error_response(
                "INVALID_REQUEST",
                "Query parameter 'risk_level' must be one of: low, suspicious, high.",
                400,
            )
        risk_level = risk_raw

    type_raw = (request.args.get("scan_type") or "").strip().lower()
    scan_type = None
    if type_raw:
        if type_raw not in ("email", "url"):
            return _error_response(
                "INVALID_REQUEST",
                "Query parameter 'scan_type' must be one of: email, url.",
                400,
            )
        scan_type = type_raw

    query = (request.args.get("q") or "").strip()
    if len(query) > 200:
        return _error_response("TOO_LARGE", "Search query is too long.", 413)

    db_path = current_app.config["DB_PATH"]
    items, total = history_repository.list_scans(
        db_path,
        limit=limit,
        offset=offset,
        prediction=prediction,
        risk_level=risk_level,
        scan_type=scan_type,
        query=query or None,
    )
    return jsonify({"items": items, "total": total}), 200


@api_bp.delete("/history")
def clear_history():
    limiter = current_app.config["RATE_LIMITER"]
    if not limiter.allow(request.remote_addr or "unknown"):
        return _error_response(
            "RATE_LIMITED",
            "Too many requests. Please wait a minute and try again.",
            429,
        )
    admin_token = config.ADMIN_TOKEN
    if admin_token:
        provided = (request.headers.get("X-Admin-Token") or "").strip()
        if not provided or not hmac.compare_digest(provided, admin_token):
            return _error_response(
                "UNAUTHORIZED",
                "Valid X-Admin-Token header is required to clear history.",
                401,
            )
    db_path = current_app.config["DB_PATH"]
    deleted = history_repository.clear_all_scans(db_path)
    bus = current_app.config.get("EVENT_BUS")
    if bus is not None:
        bus.publish("history_cleared", {"deleted": deleted})
    return jsonify({"status": "cleared", "deleted": deleted}), 200


@api_bp.get("/monitor/status")
def monitor_status():
    """Real-time server & detection monitoring metrics (zero synthetic data)."""
    db_path = current_app.config["DB_PATH"]
    classifier = current_app.config["CLASSIFIER"]
    bus = current_app.config.get("EVENT_BUS")
    started_at = current_app.config.get("STARTED_AT", time.time())

    db_ok = True
    recent_stats = {}
    scans_last_hour = 0
    try:
        recent_stats = history_repository.get_stats(db_path)
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
        items, _ = history_repository.list_scans(db_path, limit=200, offset=0)
        scans_last_hour = sum(1 for item in items if (item.get("created_at") or "") >= cutoff)
    except Exception:
        db_ok = False

    model_version = "unknown"
    is_synthetic = None
    try:
        if config.MODEL_METRICS_PATH.exists():
            meta = json.loads(config.MODEL_METRICS_PATH.read_text(encoding="utf-8"))
            model_version = str(meta.get("model_version", "unknown"))
            is_synthetic = meta.get("is_synthetic")
    except Exception:
        pass

    return jsonify(
        {
            "status": "ok" if (classifier.is_loaded and db_ok) else "degraded",
            "started_at": round(float(started_at), 3),
            "server_time": round(time.time(), 3),
            "uptime_seconds": max(0, int(time.time() - started_at)),
            "model_loaded": bool(classifier.is_loaded),
            "model_version": model_version,
            "is_synthetic_model": is_synthetic,
            "database_ok": db_ok,
            "active_subscribers": bus.subscriber_count() if bus is not None else 0,
            "scans_last_hour": scans_last_hour,
            "admin_protection_enabled": bool(config.ADMIN_TOKEN),
            "stats": recent_stats,
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
    ), 200


@api_bp.get("/stream")
def event_stream():
    """Server-Sent Events stream broadcasting genuine scan & history events."""
    bus = current_app.config["EVENT_BUS"]
    subscriber = bus.subscribe()

    def generate():
        try:
            yield ": connected\n\n"
            while True:
                try:
                    msg = subscriber.get(timeout=15)
                    yield f"data: {msg}\n\n"
                except queue.Empty:
                    yield ": keepalive\n\n"
        except GeneratorExit:
            pass
        finally:
            bus.unsubscribe(subscriber)

    return Response(
        stream_with_context(generate()),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@api_bp.get("/stats")
def stats():
    db_path = current_app.config["DB_PATH"]
    return jsonify(history_repository.get_stats(db_path)), 200


@api_bp.get("/export/csv")
def export_csv():
    """Export complete actual scan history as a downloadable CSV file."""
    limiter = current_app.config["RATE_LIMITER"]
    if not limiter.allow(request.remote_addr or "unknown"):
        return _error_response(
            "RATE_LIMITED",
            "Too many requests. Please wait a minute and try again.",
            429,
        )
    db_path = current_app.config["DB_PATH"]
    items, _total = history_repository.list_scans(db_path, limit=10_000, offset=0)
    csv_bytes = build_history_csv(items)
    return Response(
        csv_bytes,
        status=200,
        headers={
            "Content-Type": "text/csv; charset=utf-8",
            "Content-Disposition": 'attachment; filename="mailguard_scan_history.csv"',
        },
    )


@api_bp.get("/export/pdf/<int:scan_id>")
def export_pdf(scan_id: int):
    """Export an individual email or URL scan record as a downloadable PDF report."""
    limiter = current_app.config["RATE_LIMITER"]
    if not limiter.allow(request.remote_addr or "unknown"):
        return _error_response(
            "RATE_LIMITED",
            "Too many requests. Please wait a minute and try again.",
            429,
        )
    db_path = current_app.config["DB_PATH"]
    record = history_repository.get_scan_by_id(db_path, scan_id)
    if not record:
        return _error_response("NOT_FOUND", "Scan record not found.", 404)
    pdf_bytes = build_scan_pdf(record)
    return Response(
        pdf_bytes,
        status=200,
        headers={
            "Content-Type": "application/pdf",
            "Content-Disposition": f'attachment; filename="mailguard_report_{scan_id}.pdf"',
        },
    )
