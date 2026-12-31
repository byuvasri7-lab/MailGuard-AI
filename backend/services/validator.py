"""Request validation helpers for MailGuard AI (SR-02, SRS 6.10 & 14.3)."""
from __future__ import annotations

import config

ALLOWED_PREDICTIONS = frozenset({"safe", "spam", "phishing"})


class ValidationError(Exception):
    def __init__(self, code: str, message: str, status_code: int = 400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


def validate_scan(payload) -> tuple[str, str]:
    """Validate POST /scan JSON body and return trimmed (subject, body)."""
    subject, body, _sender, _headers = validate_scan_full(payload)
    return subject, body


def validate_scan_full(payload) -> tuple[str, str, str, str]:
    """Validate POST /scan JSON body including optional sender & headers."""
    if not isinstance(payload, dict):
        raise ValidationError("INVALID_REQUEST", "Request body must be a JSON object.", 400)

    subject = payload.get("subject", "")
    body = payload.get("body")
    sender = payload.get("sender", "")
    headers = payload.get("headers", "")

    if subject is None:
        subject = ""
    if sender is None:
        sender = ""
    if headers is None:
        headers = ""

    if not isinstance(subject, str):
        raise ValidationError("INVALID_REQUEST", "Subject must be a text string.", 400)
    if not isinstance(body, str):
        raise ValidationError("INVALID_REQUEST", "Email body must be a text string.", 400)
    if not isinstance(sender, str):
        raise ValidationError("INVALID_REQUEST", "Sender must be a text string.", 400)
    if not isinstance(headers, str):
        raise ValidationError("INVALID_REQUEST", "Headers must be a text string.", 400)

    subject = subject.strip()
    body = body.strip()
    sender = sender.strip()
    headers = headers.strip()

    if not body:
        raise ValidationError("EMPTY_BODY", "Email body is required.", 400)

    if len(subject) > config.MAX_SUBJECT_CHARS:
        raise ValidationError(
            "TOO_LARGE",
            f"Subject exceeds {config.MAX_SUBJECT_CHARS} characters.",
            413,
        )

    if len(body) > config.MAX_BODY_CHARS:
        raise ValidationError(
            "TOO_LARGE",
            f"Email body exceeds {config.MAX_BODY_CHARS} characters.",
            413,
        )

    if len(sender) > config.MAX_SENDER_CHARS:
        raise ValidationError(
            "TOO_LARGE",
            f"Sender exceeds {config.MAX_SENDER_CHARS} characters.",
            413,
        )

    if len(headers) > config.MAX_HEADERS_CHARS:
        raise ValidationError(
            "TOO_LARGE",
            f"Headers exceed {config.MAX_HEADERS_CHARS} characters.",
            413,
        )

    return subject, body, sender, headers


def validate_page(limit_raw: str | None, offset_raw: str | None, prediction_raw: str | None) -> tuple[int, int, str | None]:
    """Validate GET /history query parameters."""
    try:
        limit = int(limit_raw) if limit_raw is not None else config.HISTORY_PAGE_SIZE
    except (TypeError, ValueError):
        raise ValidationError("INVALID_REQUEST", "Query parameter 'limit' must be an integer.", 400)

    if limit < 1 or limit > config.MAX_HISTORY_PAGE_SIZE:
        raise ValidationError(
            "INVALID_REQUEST",
            f"Query parameter 'limit' must be between 1 and {config.MAX_HISTORY_PAGE_SIZE}.",
            400,
        )

    try:
        offset = int(offset_raw) if offset_raw is not None else 0
    except (TypeError, ValueError):
        raise ValidationError("INVALID_REQUEST", "Query parameter 'offset' must be an integer.", 400)

    if offset < 0:
        raise ValidationError("INVALID_REQUEST", "Query parameter 'offset' must be 0 or greater.", 400)

    prediction = None
    if prediction_raw is not None and prediction_raw.strip() != "":
        candidate = prediction_raw.strip().lower()
        if candidate not in ALLOWED_PREDICTIONS:
            raise ValidationError(
                "INVALID_REQUEST",
                "Query parameter 'prediction' must be one of: safe, spam, phishing.",
                400,
            )
        prediction = candidate

    return limit, offset, prediction
