"""Security report exporter for MailGuard AI (PDF + CSV, standard library only).

Uses actual saved scan records only — never generates fake security results.
"""
from __future__ import annotations

import csv
import io
import textwrap
from datetime import datetime, timezone

from services.risk_engine import build_safety_recommendations


def _csv_safe(value) -> str:
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def build_history_csv(items: list[dict]) -> bytes:
    """Export actual scan history records as UTF-8 CSV bytes."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "id",
            "scan_type",
            "subject_or_url",
            "sender",
            "prediction",
            "risk_level",
            "risk_percentage",
            "confidence",
            "urls",
            "reasons",
            "created_at",
        ]
    )
    for item in items:
        urls_joined = "; ".join(
            u.get("url", "") if isinstance(u, dict) else str(u) for u in (item.get("urls") or [])
        )
        reasons_joined = " | ".join(item.get("reasons") or [])
        score = item.get("threat_score")
        conf = item.get("confidence")
        writer.writerow(
            [
                item.get("id", ""),
                _csv_safe(item.get("scan_type", "email")),
                _csv_safe(item.get("subject", "")),
                _csv_safe(item.get("sender", "Unknown")),
                _csv_safe(item.get("prediction", "")),
                _csv_safe(item.get("risk_level", "")),
                f"{score}%" if isinstance(score, (int, float)) else "N/A",
                f"{float(conf):.4f}" if isinstance(conf, (int, float)) and conf > 0 else "N/A",
                _csv_safe(urls_joined),
                _csv_safe(reasons_joined),
                _csv_safe(item.get("created_at", "")),
            ]
        )
    return buf.getvalue().encode("utf-8")


def _pdf_escape(text: str) -> str:
    # Keep printable ASCII safe for built-in Helvetica Type1 font
    clean = str(text or "").encode("ascii", errors="replace").decode("ascii")
    return clean.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _build_pdf_document(content_streams: list[bytes]) -> bytes:
    """Assemble a valid multi-page PDF 1.4 file with built-in Helvetica fonts."""
    objects: list[bytes] = []

    def add_obj(data: bytes) -> int:
        objects.append(data)
        return len(objects)

    catalog_id = add_obj(b"")  # placeholder 1
    pages_id = add_obj(b"")  # placeholder 2
    font_reg_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    font_bold_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")

    page_ids: list[int] = []
    for stream in content_streams:
        content_id = add_obj(
            f"<< /Length {len(stream)} >>\nstream\n".encode("ascii")
            + stream
            + b"\nendstream"
        )
        page_id = add_obj(
            (
                f"<< /Type /Page /Parent {pages_id} 0 R "
                f"/MediaBox [0 0 612 792] "
                f"/Resources << /Font << /F1 {font_reg_id} 0 R /F2 {font_bold_id} 0 R >> >> "
                f"/Contents {content_id} 0 R >>"
            ).encode("ascii")
        )
        page_ids.append(page_id)

    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects[pages_id - 1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode("ascii")
    objects[catalog_id - 1] = f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode("ascii")

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for idx, obj in enumerate(objects, start=1):
        offsets.append(len(out))
        out.extend(f"{idx} 0 obj\n".encode("ascii"))
        out.extend(obj)
        out.extend(b"\nendobj\n")

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))

    out.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_id} 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(out)


def build_scan_pdf(record: dict) -> bytes:
    """Generate a formatted MailGuard AI PDF security report for a single scan."""
    is_url = record.get("scan_type") == "url" or record.get("sender") == "URL Scanner"
    report_kind = "URL Security Report" if is_url else "Email Security Report"
    risk_level = (record.get("risk_level") or "low").lower()
    prediction = (record.get("prediction") or "safe").lower()

    if prediction == "phishing" or risk_level == "high":
        class_label = "Phishing"
        risk_label = "High Risk"
    elif prediction == "spam":
        class_label = "Spam"
        risk_label = "Spam"
    elif risk_level == "suspicious":
        class_label = "Suspicious"
        risk_label = "Medium Risk"
    else:
        class_label = "Safe"
        risk_label = "Low Risk"

    risk_rgb = {
        "high": (0.725, 0.110, 0.110),
        "suspicious": (0.706, 0.325, 0.035),
        "low": (0.106, 0.498, 0.231),
    }.get(risk_level, (0.043, 0.122, 0.227))

    score = record.get("threat_score")
    score_text = f"{int(score)}%" if isinstance(score, (int, float)) else "N/A (legacy record)"
    created_at = record.get("created_at") or "Unknown"
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    reasons = record.get("reasons") or ["No obvious threats found in the text or links."]
    urls = record.get("urls") or []
    recommendations = build_safety_recommendations(risk_level, urls, [])

    lines: list[str] = []

    def draw_text(x: float, y: float, text: str, font: str = "F1", size: int = 10, rgb=(0.10, 0.11, 0.13)):
        r, g, b = rgb
        lines.append(f"BT /{font} {size} Tf {r:.3f} {g:.3f} {b:.3f} rg 1 0 0 1 {x:.1f} {y:.1f} Tm ({_pdf_escape(text)}) Tj ET")

    def draw_rect(x: float, y: float, w: float, h: float, rgb):
        r, g, b = rgb
        lines.append(f"{r:.3f} {g:.3f} {b:.3f} rg {x:.1f} {y:.1f} {w:.1f} {h:.1f} re f")

    # Header banner (MailGuard navy #0B1F3A)
    draw_rect(0, 712, 612, 80, (0.043, 0.122, 0.227))
    draw_text(42, 756, "MailGuard AI", "F2", 22, (1, 1, 1))
    draw_text(42, 734, f"AI-Based Spam & Email Threat Detection Platform  |  {report_kind}", "F1", 10, (0.84, 0.89, 1.0))

    # Metadata block
    y = 682
    draw_text(42, y, f"Report ID: #{record.get('id', 'N/A')}", "F2", 10)
    draw_text(220, y, f"Scan Date: {created_at}", "F1", 10)
    y -= 16
    draw_text(42, y, f"Scan Type: {'URL Scan' if is_url else 'Email Scan'}", "F1", 10)
    draw_text(220, y, f"Generated: {generated_at}", "F1", 10)
    y -= 18
    for wrapped in textwrap.wrap(f"Subject / Target: {record.get('subject') or '(No subject)'}", width=82)[:2]:
        draw_text(42, y, wrapped, "F2", 10)
        y -= 14
    if not is_url:
        draw_text(42, y, f"Sender: {record.get('sender') or 'Unknown'}", "F1", 10)
        y -= 14

    # Verdict summary box
    y -= 12
    draw_rect(42, y - 48, 528, 56, (0.96, 0.97, 0.98))
    draw_rect(42, y - 48, 6, 56, risk_rgb)
    draw_text(60, y - 16, f"Classification: {class_label}   |   Risk Level: {risk_label}", "F2", 12, risk_rgb)
    draw_text(60, y - 36, f"Risk Percentage (Threat Score): {score_text}", "F1", 11, (0.15, 0.17, 0.21))
    y -= 72

    def check_page_space(needed: int = 24):
        nonlocal y, lines
        if y < 60 + needed:
            pages.append("\n".join(lines).encode("ascii"))
            lines = []
            y = 740

    pages: list[bytes] = []

    # Detected URLs
    draw_text(42, y, "Detected URLs (Static Heuristic Check - Non-Clickable)", "F2", 12, (0.043, 0.122, 0.227))
    y -= 18
    if not urls:
        draw_text(52, y, "- No URLs detected in this scan record.", "F1", 10)
        y -= 16
    else:
        for u in urls[:12]:
            check_page_space(32)
            url_str = u.get("url", "") if isinstance(u, dict) else str(u)
            flags = ", ".join(u.get("flags", [])) if isinstance(u, dict) else ""
            for wline in textwrap.wrap(f"- {url_str}", width=84)[:2]:
                draw_text(52, y, wline, "F1", 9)
                y -= 13
            if flags:
                draw_text(62, y, f"Flags: {flags}", "F1", 9, (0.45, 0.45, 0.48))
                y -= 13

    # Threat Explanations
    y -= 10
    check_page_space(40)
    draw_text(42, y, "Threat Explanations", "F2", 12, (0.043, 0.122, 0.227))
    y -= 18
    for reason in reasons:
        for wline in textwrap.wrap(f"- {reason}", width=86):
            check_page_space(16)
            draw_text(52, y, wline, "F1", 10)
            y -= 14

    # Safety Recommendations
    y -= 10
    check_page_space(40)
    draw_text(42, y, "Safety Recommendations", "F2", 12, (0.043, 0.122, 0.227))
    y -= 18
    for rec in recommendations:
        for wline in textwrap.wrap(f"- {rec}", width=86):
            check_page_space(16)
            draw_text(52, y, wline, "F1", 10)
            y -= 14

    # Footer disclaimer
    y = max(36, y - 18)
    draw_text(
        42,
        y,
        "Disclaimer: Static heuristic & ML guidance only, not a guarantee. No live threat-intelligence feed connected.",
        "F1",
        8,
        (0.45, 0.45, 0.48),
    )

    pages.append("\n".join(lines).encode("ascii"))
    return _build_pdf_document(pages)
