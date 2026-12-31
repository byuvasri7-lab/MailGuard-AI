"""SQLite repository for scan_history using parameterised queries only (DR-01..DR-03)."""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Optional

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS email_samples (
    id INTEGER PRIMARY KEY,
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    label TEXT NOT NULL CHECK(label IN ('safe', 'spam', 'phishing'))
);
CREATE TABLE IF NOT EXISTS scan_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    subject TEXT,
    preview TEXT,
    prediction TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    confidence REAL,
    reasons TEXT,
    urls TEXT,
    created_at TEXT NOT NULL,
    sender TEXT,
    threat_score INTEGER
);
"""


def _connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(_connect(db_path)) as conn, conn:
        conn.executescript(SCHEMA_SQL)
        # Non-destructive migration for existing databases
        existing_cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(scan_history)").fetchall()
        }
        if "sender" not in existing_cols:
            conn.execute("ALTER TABLE scan_history ADD COLUMN sender TEXT")
        if "threat_score" not in existing_cols:
            conn.execute("ALTER TABLE scan_history ADD COLUMN threat_score INTEGER")


def _row_to_dict(row: sqlite3.Row) -> dict:
    raw_urls = json.loads(row["urls"]) if row["urls"] else []
    # Support both seeded dummy rows (list[str]) and API rows (list[dict])
    normalized_urls = []
    for entry in raw_urls:
        if isinstance(entry, str):
            normalized_urls.append({"url": entry, "flags": []})
        elif isinstance(entry, dict):
            normalized_urls.append(
                {
                    "url": str(entry.get("url", "")),
                    "flags": list(entry.get("flags", [])),
                    "risk_level": entry.get("risk_level"),
                    "explanations": list(entry.get("explanations", [])),
                    "analysis_source": entry.get("analysis_source", "heuristic"),
                    "threat_intel_verified": bool(entry.get("threat_intel_verified", False)),
                }
            )
    col_keys = row.keys()
    raw_sender = row["sender"] if "sender" in col_keys else None
    raw_score = row["threat_score"] if "threat_score" in col_keys else None
    sender_val = raw_sender if raw_sender else "Unknown"
    scan_type = "url" if sender_val == "URL Scanner" else "email"
    return {
        "id": int(row["id"]),
        "scan_type": scan_type,
        "subject": row["subject"] or "",
        "preview": row["preview"] or "",
        "sender": sender_val,
        "prediction": row["prediction"],
        "risk_level": row["risk_level"],
        "confidence": float(row["confidence"]) if row["confidence"] is not None else 0.0,
        "threat_score": int(raw_score) if raw_score is not None else None,
        "reasons": json.loads(row["reasons"]) if row["reasons"] else [],
        "urls": normalized_urls,
        "created_at": row["created_at"],
    }


def add_scan(
    db_path: Path,
    *,
    subject: str,
    preview: str,
    prediction: str,
    risk_level: str,
    confidence: Optional[float],
    reasons: list[str],
    urls: list[dict],
    created_at: str,
    sender: Optional[str] = None,
    threat_score: Optional[int] = None,
) -> int:
    sql = """
        INSERT INTO scan_history
            (subject, preview, prediction, risk_level, confidence, reasons, urls, created_at, sender, threat_score)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """
    with closing(_connect(db_path)) as conn, conn:
        cur = conn.execute(
            sql,
            (
                subject,
                preview,
                prediction,
                risk_level,
                float(confidence) if confidence is not None else None,
                json.dumps(reasons),
                json.dumps(urls),
                created_at,
                sender,
                int(threat_score) if threat_score is not None else None,
            ),
        )
        return int(cur.lastrowid)


def list_scans(
    db_path: Path,
    *,
    limit: int = 20,
    offset: int = 0,
    prediction: Optional[str] = None,
    risk_level: Optional[str] = None,
    scan_type: Optional[str] = None,
    query: Optional[str] = None,
) -> tuple[list[dict], int]:
    clauses: list[str] = []
    params: list[object] = []

    if prediction:
        clauses.append("prediction = ?")
        params.append(prediction)
    if risk_level:
        clauses.append("risk_level = ?")
        params.append(risk_level)
    if scan_type == "url":
        clauses.append("sender = 'URL Scanner'")
    elif scan_type == "email":
        clauses.append("(sender IS NULL OR sender != 'URL Scanner')")
    if query:
        like = f"%{query.strip().lower()}%"
        clauses.append(
            "(LOWER(COALESCE(subject, '')) LIKE ? "
            "OR LOWER(COALESCE(preview, '')) LIKE ? "
            "OR LOWER(COALESCE(sender, '')) LIKE ? "
            "OR LOWER(COALESCE(urls, '')) LIKE ?)"
        )
        params.extend([like, like, like, like])

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    with closing(_connect(db_path)) as conn:
        total = int(
            conn.execute(f"SELECT COUNT(*) FROM scan_history {where_sql}", params).fetchone()[0]
        )
        rows = conn.execute(
            f"""
            SELECT id, subject, preview, prediction, risk_level, confidence, reasons, urls, created_at, sender, threat_score
            FROM scan_history
            {where_sql}
            ORDER BY created_at DESC, id DESC
            LIMIT ? OFFSET ?
            """,
            [*params, limit, offset],
        ).fetchall()
    return [_row_to_dict(r) for r in rows], total


def get_scan_by_id(db_path: Path, scan_id: int) -> Optional[dict]:
    with closing(_connect(db_path)) as conn:
        row = conn.execute(
            """
            SELECT id, subject, preview, prediction, risk_level, confidence, reasons, urls, created_at, sender, threat_score
            FROM scan_history
            WHERE id = ?
            """,
            (int(scan_id),),
        ).fetchone()
    return _row_to_dict(row) if row else None


def clear_all_scans(db_path: Path) -> int:
    with closing(_connect(db_path)) as conn, conn:
        cur = conn.execute("DELETE FROM scan_history")
        return int(cur.rowcount or 0)


def get_stats(db_path: Path) -> dict:
    with closing(_connect(db_path)) as conn:
        rows = conn.execute(
            "SELECT prediction, COUNT(*) AS cnt FROM scan_history GROUP BY prediction"
        ).fetchall()
        type_rows = conn.execute(
            """
            SELECT
                SUM(CASE WHEN sender = 'URL Scanner' THEN 1 ELSE 0 END) AS url_scans,
                SUM(CASE WHEN sender IS NULL OR sender != 'URL Scanner' THEN 1 ELSE 0 END) AS email_scans
            FROM scan_history
            """
        ).fetchone()
        risk_rows = conn.execute(
            "SELECT risk_level, COUNT(*) AS cnt FROM scan_history GROUP BY risk_level"
        ).fetchall()
        cat_row = conn.execute(
            """
            SELECT
                SUM(CASE WHEN (prediction = 'phishing' OR risk_level = 'high') THEN 1 ELSE 0 END) AS phishing_count,
                SUM(CASE WHEN prediction = 'spam' AND risk_level != 'high' THEN 1 ELSE 0 END) AS spam_count,
                SUM(CASE WHEN prediction = 'safe' AND risk_level = 'suspicious' THEN 1 ELSE 0 END) AS suspicious_count,
                SUM(CASE WHEN prediction = 'safe' AND risk_level = 'low' THEN 1 ELSE 0 END) AS safe_count
            FROM scan_history
            """
        ).fetchone()
        avg_row = conn.execute(
            "SELECT AVG(threat_score) AS avg_score FROM scan_history WHERE threat_score IS NOT NULL"
        ).fetchone()
    counts = {"safe": 0, "spam": 0, "phishing": 0}
    for row in rows:
        pred = row["prediction"]
        if pred in counts:
            counts[pred] = int(row["cnt"])
    risk_counts = {"low": 0, "suspicious": 0, "high": 0}
    for row in risk_rows:
        lvl = row["risk_level"]
        if lvl in risk_counts:
            risk_counts[lvl] = int(row["cnt"])
    total = sum(counts.values())
    url_scans = int(type_rows["url_scans"] or 0) if type_rows else 0
    email_scans = int(type_rows["email_scans"] or 0) if type_rows else 0
    cat_safe = int(cat_row["safe_count"] or 0) if cat_row else 0
    cat_spam = int(cat_row["spam_count"] or 0) if cat_row else 0
    cat_susp = int(cat_row["suspicious_count"] or 0) if cat_row else 0
    cat_phish = int(cat_row["phishing_count"] or 0) if cat_row else 0
    threats = counts["spam"] + counts["phishing"]
    threat_pct = round((threats / total) * 100, 1) if total > 0 else 0.0
    avg_score = round(float(avg_row["avg_score"]), 1) if avg_row and avg_row["avg_score"] is not None else None
    return {
        "total": total,
        "email_scans": email_scans,
        "url_scans": url_scans,
        "safe": counts["safe"],
        "spam": counts["spam"],
        "phishing": counts["phishing"],
        "category_counts": {
            "safe": cat_safe,
            "spam": cat_spam,
            "suspicious": cat_susp,
            "phishing": cat_phish,
        },
        "risk_low": risk_counts["low"],
        "risk_suspicious": risk_counts["suspicious"],
        "risk_high": risk_counts["high"],
        "threat_count": threats,
        "threat_detection_percentage": threat_pct,
        "average_threat_score": avg_score,
    }
