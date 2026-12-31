"""Sender Reputation Analysis service for MailGuard AI.

Pure Python standard-library implementation:
- Extracts & validates sender display name, email address, and domain.
- Detects suspicious address patterns and display-name / address mismatches.
- Parses real SPF, DKIM, and DMARC results from pasted authentication headers.
- Returns "Unknown" whenever sender or auth-header info is unavailable (never invents results).
"""
from __future__ import annotations

import re
from email.utils import parseaddr

import config
from services.masking import mask_text

EMAIL_FORMAT_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
EMBEDDED_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
FROM_HEADER_RE = re.compile(r"^From:\s*(.+)$", re.IGNORECASE | re.MULTILINE)
AUTH_RESULT_RE = re.compile(
    r"\b(spf|dkim|dmarc)\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror|bestguesspass)\b",
    re.IGNORECASE,
)
RECEIVED_SPF_RE = re.compile(
    r"^Received-SPF:\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b",
    re.IGNORECASE | re.MULTILINE,
)

STRONG_SENDER_FLAGS = frozenset(
    {
        "display_name_email_mismatch",
        "lookalike_brand_domain",
        "punycode_domain",
        "spf_fail",
        "dkim_fail",
        "dmarc_fail",
    }
)

WEAK_SENDER_FLAGS = frozenset(
    {
        "invalid_email_format",
        "free_mail_with_brand_name",
        "suspicious_tld",
        "excessive_digits",
        "excessive_hyphens",
        "many_subdomains",
        "disposable_domain",
        "display_name_brand_mismatch",
        "spf_softfail",
        "dmarc_none",
    }
)


def _extract_from_header(text: str) -> str:
    if not text:
        return ""
    match = FROM_HEADER_RE.search(text)
    return match.group(1).strip() if match else ""


def _parse_auth_headers(headers_text: str, body_text: str) -> dict[str, str]:
    """Parse SPF, DKIM, and DMARC outcomes from actual headers only.

    Returns 'Unknown' when a mechanism is absent — never invents values.
    """
    auth = {"spf": "Unknown", "dkim": "Unknown", "dmarc": "Unknown"}
    sources = [s for s in (headers_text or "", body_text or "") if s.strip()]
    if not sources:
        return auth

    combined = "\n".join(sources)

    for mech, outcome in AUTH_RESULT_RE.findall(combined):
        key = mech.lower()
        if auth[key] == "Unknown":
            auth[key] = outcome.lower()

    if auth["spf"] == "Unknown":
        spf_match = RECEIVED_SPF_RE.search(combined)
        if spf_match:
            auth["spf"] = spf_match.group(1).lower()

    return auth


def _domain_matches_brand(domain: str, brand: str) -> bool:
    labels = domain.lower().split(".")
    if len(labels) < 2:
        return False
    return labels[-2] == brand or domain.lower().endswith(f".{brand}.com")


def analyze_sender(
    sender_input: str = "",
    headers_text: str = "",
    body_text: str = "",
) -> dict:
    """Analyse sender identity, domain patterns, mismatch, and SPF/DKIM/DMARC."""
    raw_sender = (sender_input or "").strip()
    if not raw_sender:
        raw_sender = _extract_from_header(headers_text) or _extract_from_header(body_text)

    auth = _parse_auth_headers(headers_text, body_text)
    flags: list[str] = []
    reasons: list[str] = []

    # Case 1: No sender address available
    if not raw_sender:
        auth_flags, auth_reasons = _evaluate_auth(auth)
        flags.extend(auth_flags)
        reasons.extend(auth_reasons)
        risk = _decide_sender_risk(flags, has_sender=False)
        return {
            "status": "unknown",
            "valid": False,
            "display_name": "",
            "email": "Unknown",
            "masked_email": "Unknown",
            "domain": "Unknown",
            "authentication": auth,
            "flags": flags,
            "risk_level": risk,
            "score_adjustment": _score_adjustment(flags),
            "reasons": reasons or ["Sender email address was not provided."],
        }

    # Handle unquoted email addresses in display name (a common spoofing trick
    # like 'security@paypal.com <scam@evil.com>' that parseaddr can mis-split).
    angle_match = re.match(r"^(.*?)\s*<([^>]+)>\s*$", raw_sender)
    if angle_match:
        display_name = angle_match.group(1).strip().strip('"').strip()
        email_addr = angle_match.group(2).strip().lower()
    else:
        display_name, email_addr = parseaddr(raw_sender)
        display_name = display_name.strip().strip('"').strip()
        email_addr = email_addr.strip().lower()

    # Handle bare display string containing an invalid/partial address
    if not email_addr and raw_sender:
        email_addr = raw_sender.strip().lower()

    is_valid = bool(EMAIL_FORMAT_RE.match(email_addr))
    domain = email_addr.split("@", 1)[1] if "@" in email_addr else ""
    local_part = email_addr.split("@", 1)[0] if "@" in email_addr else ""

    if not is_valid:
        flags.append("invalid_email_format")
        reasons.append("The sender email address format appears invalid or incomplete.")
    else:
        # Local-part suspicious patterns
        digits = sum(ch.isdigit() for ch in local_part)
        if len(local_part) >= 6 and digits >= 4 and (digits / len(local_part)) >= 0.4:
            flags.append("excessive_digits")
            reasons.append("The sender address contains an unusually high number of digits.")

        # Domain analysis
        domain_labels = [lbl for lbl in domain.split(".") if lbl]
        tld = domain_labels[-1] if domain_labels else ""

        if domain.count("-") >= 3:
            flags.append("excessive_hyphens")
            reasons.append("The sender domain contains multiple hyphens, a common spoofing pattern.")

        if any(lbl.startswith("xn--") for lbl in domain_labels):
            flags.append("punycode_domain")
            reasons.append("The sender domain uses punycode (xn--) encoding that can mimic trusted brands.")

        if len(domain_labels) - 2 > config.MAX_SUBDOMAIN_LEVELS:
            flags.append("many_subdomains")
            reasons.append("The sender domain has an unusually large number of subdomains.")

        if tld in config.SUSPICIOUS_TLDS:
            flags.append("suspicious_tld")
            reasons.append(f"The sender uses a higher-risk top-level domain (.{tld}).")

        if domain in config.DISPOSABLE_EMAIL_DOMAINS:
            flags.append("disposable_domain")
            reasons.append("The sender appears to use a disposable or temporary email domain.")

        # Lookalike brand check on domain
        for brand in config.KNOWN_BRANDS:
            if brand in domain and not _domain_matches_brand(domain, brand):
                flags.append("lookalike_brand_domain")
                reasons.append(f'The sender domain appears to imitate the brand "{brand}".')
                break

        # Display-name vs sender-address mismatch checks
        if display_name:
            embedded = EMBEDDED_EMAIL_RE.search(display_name)
            if embedded and embedded.group(0).lower() != email_addr:
                flags.append("display_name_email_mismatch")
                reasons.append("The display name contains a different email address than the actual sender.")

            disp_lower = display_name.lower()
            for brand in config.KNOWN_BRANDS:
                if brand in disp_lower and not _domain_matches_brand(domain, brand):
                    if domain in config.FREE_EMAIL_DOMAINS:
                        flags.append("free_mail_with_brand_name")
                        reasons.append(
                            f'The display name mentions "{brand}", but the email comes from a free mail provider ({domain}).'
                        )
                    else:
                        flags.append("display_name_brand_mismatch")
                        reasons.append(
                            f'The display name mentions "{brand}", which does not match the sender domain ({domain}).'
                        )
                    break

    # Authentication header checks (SPF / DKIM / DMARC)
    auth_flags, auth_reasons = _evaluate_auth(auth)
    flags.extend(auth_flags)
    reasons.extend(auth_reasons)

    unique_flags = list(dict.fromkeys(flags))
    risk = _decide_sender_risk(unique_flags, has_sender=True)

    if not reasons:
        reasons.append(
            "Sender address format looks valid with no obvious spoofing patterns. "
            "Authentication status is shown from available headers only."
        )

    return {
        "status": "analyzed",
        "valid": is_valid,
        "display_name": display_name,
        "email": email_addr if email_addr else "Unknown",
        "masked_email": mask_text(email_addr) if is_valid else "Unknown",
        "domain": domain if domain else "Unknown",
        "authentication": auth,
        "flags": unique_flags,
        "risk_level": risk,
        "score_adjustment": _score_adjustment(unique_flags),
        "reasons": reasons,
    }


def _evaluate_auth(auth: dict[str, str]) -> tuple[list[str], list[str]]:
    flags: list[str] = []
    reasons: list[str] = []

    if auth["spf"] in ("fail", "permerror"):
        flags.append("spf_fail")
        reasons.append(f"SPF authentication reported {auth['spf'].upper()} in the provided headers.")
    elif auth["spf"] == "softfail":
        flags.append("spf_softfail")
        reasons.append("SPF authentication reported SOFTFAIL — the sending server may not be authorised.")

    if auth["dkim"] in ("fail", "permerror"):
        flags.append("dkim_fail")
        reasons.append(f"DKIM signature check reported {auth['dkim'].upper()} in the provided headers.")

    if auth["dmarc"] in ("fail", "permerror"):
        flags.append("dmarc_fail")
        reasons.append(f"DMARC policy check reported {auth['dmarc'].upper()} in the provided headers.")
    elif auth["dmarc"] == "none":
        flags.append("dmarc_none")
        reasons.append("DMARC policy check reported NONE (no DMARC record applied).")

    return flags, reasons


def _decide_sender_risk(flags: list[str], *, has_sender: bool) -> str:
    flag_set = set(flags)
    if flag_set & STRONG_SENDER_FLAGS:
        return "high"
    if flag_set & WEAK_SENDER_FLAGS:
        return "suspicious"
    if not has_sender:
        return "unknown"
    return "low"


def _score_adjustment(flags: list[str]) -> int:
    total = 0
    for flag in flags:
        if flag in STRONG_SENDER_FLAGS:
            total += 15
        elif flag in WEAK_SENDER_FLAGS:
            total += 6
    return min(total, 25)
