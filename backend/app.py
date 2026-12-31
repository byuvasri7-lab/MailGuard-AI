"""MailGuard AI Flask application factory and entrypoint."""
from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import Optional

from flask import Flask, jsonify, render_template
from flask_cors import CORS

import config
from database.history_repository import init_db
from routes.api import api_bp
from services.classifier import EmailClassifier
from services.event_bus import EventBus
from services.rate_limiter import RateLimiter

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("mailguard")


def create_app(
    *,
    db_path: Optional[Path] = None,
    model_path: Optional[Path] = None,
    rate_limit_per_minute: Optional[int] = None,
    classifier_override=None,
) -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = config.MAX_REQUEST_BYTES

    resolved_db = Path(db_path) if db_path else config.DB_PATH
    resolved_model = Path(model_path) if model_path else config.MODEL_PATH
    limit = (
        rate_limit_per_minute
        if rate_limit_per_minute is not None
        else config.RATE_LIMIT_PER_MINUTE
    )

    init_db(resolved_db)
    app.config["DB_PATH"] = resolved_db
    app.config["CLASSIFIER"] = (
        classifier_override
        if classifier_override is not None
        else EmailClassifier(resolved_model)
    )
    app.config["RATE_LIMITER"] = RateLimiter(max_requests=limit, window_seconds=60)
    app.config["EVENT_BUS"] = EventBus()
    app.config["STARTED_AT"] = time.time()

    CORS(app, resources={r"/*": {"origins": config.CORS_ORIGINS}})
    app.register_blueprint(api_bp)

    @app.after_request
    def add_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.errorhandler(413)
    def handle_too_large(_err):
        return (
            jsonify({"error": {"code": "TOO_LARGE", "message": "Request payload is too large."}}),
            413,
        )

    @app.errorhandler(404)
    def handle_not_found(_err):
        return (
            jsonify({"error": {"code": "NOT_FOUND", "message": "Endpoint not found."}}),
            404,
        )

    @app.errorhandler(Exception)
    def handle_unexpected(_err):
        # Never leak stack traces or internal details to clients (SR-10)
        logger.exception("Unhandled server error")
        return (
            jsonify({"error": {"code": "SERVER_ERROR", "message": "An unexpected server error occurred."}}),
            500,
        )

    return app


app = create_app()

if __name__ == "__main__":
    # Debug mode is strictly controlled by FLASK_DEBUG env var (SR-07)
    app.run(host=config.HOST, port=config.PORT, debug=config.DEBUG)
