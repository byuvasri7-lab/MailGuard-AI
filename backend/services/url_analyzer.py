"""Advanced heuristic URL Security Detection Module (SRS 9.1 & 14.5).

NEVER fetches, resolves, or opens any extracted URL (SR-01).
All checks are static heuristics — clearly marked with analysis_source="heuristic"
and threat_intel_verified=False so no fake verification is ever reported.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

import config

URL_EXTRACT_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"'\]\)]+", re.IGNORECASE)
TRAILING_PUNCT = ".,;:!?)]}\"'”’"

# Simple digit-substitution map used in common lookalike brand spoofing (e.g., paypa1 -> paypal)
_LEET_MAP = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t"})

# Multi-label public suffixes treated as a single TLD for accurate registered-domain checks
_MULTI_PART_TLDS = frozenset(
    {"co.in", "ac.in", "gov.in", "org.in", "edu.in", "co.uk", "ac.uk", "org.uk", "com.au", "co.nz"}
)

_SUSPICIOUS_PATH_TOKENS = (
    "login",
    "signin",
    "verify",
    "update",
    "secure",
    "account",
    "password",
    "otp",
    "kyc",
    "banking",
    "confirm",
    "wallet",
)

URL_FLAG_EXPLANATIONS = {
    "ip_host": "Uses a raw IP address instead of a registered website name.",
    "at_symbol": "Contains an '@' symbol, which can hide the true destination host.",
    "lookalike_brand": "Domain appears to imitate a known brand name (possible impersonation).",
    "punycode": "Uses punycode (xn--) encoding that can disguise lookalike characters.",
    "shortener": "Uses a link-shortening service that conceals the final destination.",
    "many_subdomains": "Contains more than 3 subdomain levels, often used to make fake links look legitimate.",
    "no_https": "Uses unencrypted HTTP instead of HTTPS — traffic can be read or altered in transit.",
    "long_url": "Unusually long URL that may obscure tracking or deceptive parameters.",
    "suspicious_tld": "Uses a higher-risk or non-standard domain extension.",
    "suspicious_pattern": "Contains suspicious structural patterns (excessive hyphens, redirect markers, or credential-harvesting paths).",
    "encoded_obfuscation": "Uses heavy URL percent-encoding (%xx) which can disguise the real path or destination.",
    "unreadable": "URL could not be parsed cleanly and should be treated with caution.",
}

URL_FLAG_POINTS = {
    "ip_host": 38,
    "at_symbol": 35,
    "lookalike_brand": 40,
    "punycode": 36,
    "shortener": 20,
    "many_subdomains": 16,
    "suspicious_tld": 18,
    "suspicious_pattern": 18,
    "encoded_obfuscation": 16,
    "no_https": 12,
    "long_url": 10,
    "unreadable": 30,
}

URL_RECOMMENDATIONS = {
    "safe": [
        "No obvious heuristic threats were detected in this URL.",
        "A Low Risk result does NOT guarantee a website is safe — always check the domain before entering credentials.",
        "Note that HTTPS only encrypts your connection; phishing sites can also use HTTPS.",
    ],
    "suspicious": [
        "Proceed with caution before opening this link.",
        "Verify the exact registered domain name and avoid entering passwords or OTPs if unsure.",
        "When possible, visit the official website by typing the address manually.",
    ],
    "malicious": [
        "Do NOT open this link or reply to the message containing it.",
        "Never enter passwords, PINs, card numbers, or OTPs on this site.",
        "Contact the organisation directly through its official website or phone number.",
    ],
}


def extract_urls(subject: str, body: str, max_urls: int = config.MAX_URLS) -> tuple[list[str], bool]:
    """Extract unique URLs from subject + body in order of appearance."""
    combined = f"{subject or ''}\n{body or ''}"
    seen: set[str] = set()
    unique: list[str] = []
    for match in URL_EXTRACT_RE.findall(combined):
        cleaned = match.rstrip(TRAILING_PUNCT)
        if not cleaned or cleaned in seen:
            continue
        seen.add(cleaned)
        unique.append(cleaned)
    truncated = len(unique) > max_urls
    return unique[:max_urls], truncated


def _is_ip_address(host: str) -> bool:
    if not host:
        return False
    stripped = host.strip("[]")
    try:
        ipaddress.ip_address(stripped)
        return True
    except ValueError:
        return False


def _split_domain_parts(host: str) -> tuple[str, str, str]:
    """Return (subdomains, registered_label, tld_suffix) respecting multi-part TLDs."""
    labels = [lbl for lbl in host.lower().split(".") if lbl]
    if len(labels) < 2:
        return "", host.lower(), ""
    if len(labels) >= 3 and ".".join(labels[-2:]) in _MULTI_PART_TLDS:
        tld = ".".join(labels[-2:])
        reg = labels[-3]
        sub = ".".join(labels[:-3])
        return sub, reg, tld
    tld = labels[-1]
    reg = labels[-2]
    sub = ".".join(labels[:-2])
    return sub, reg, tld


def _has_lookalike_brand(host: str) -> bool:
    """Flag hosts that imitate a known brand while avoiding legitimate official subdomains.

    Legitimate (NOT flagged):
      - paypal.com, www.paypal.com, paypal.co.in
      - accounts.google.com, login.microsoft.com
    Suspicious (flagged):
      - paypal.com.evil.xyz
      - samplebank-secure-login.example.test
      - paypa1.com, g00gle.example.com
    """
    if not host or _is_ip_address(host):
        return False
    lower_host = host.lower()
    subdomains, registered, _tld = _split_domain_parts(lower_host)
    normalized_reg = registered.translate(_LEET_MAP)
    normalized_sub = subdomains.translate(_LEET_MAP)

    for brand in config.KNOWN_BRANDS:
        # Legitimate official domain or official subdomain (e.g. accounts.google.com)
        if registered == brand:
            continue
        # Misleading brand name embedded in subdomain of a DIFFERENT domain (e.g. paypal.com.evil.xyz)
        if brand in subdomains or (brand in normalized_sub and brand not in subdomains):
            return True
        # Compound/hyphenated registered label imitating a brand (e.g. samplebank-secure-login)
        if brand in registered and registered != brand:
            return True
        # Digit-substitution lookalike on registered label (e.g. paypa1 -> paypal)
        if normalized_reg == brand and registered != brand:
            return True
    return False


def _has_suspicious_pattern(raw_url: str, host: str, path: str, query: str) -> bool:
    if host.count("-") >= 3:
        return True
    target = f"{path}?{query}".lower()
    if "//" in (path or ""):
        return True
    if any(tok in target for tok in _SUSPICIOUS_PATH_TOKENS):
        tld = host.split(".")[-1] if "." in host else ""
        if host.count("-") >= 1 or tld in config.SUSPICIOUS_TLDS or raw_url.lower().startswith("http://"):
            return True
    return False


def _has_encoded_obfuscation(raw_url: str) -> bool:
    pct_tokens = re.findall(r"%[0-9a-fA-F]{2}", raw_url)
    return len(pct_tokens) >= 4


def _classify_url_risk(flags: list[str]) -> str:
    flag_set = set(flags)
    if flag_set & config.STRONG_URL_FLAGS:
        return "malicious"
    if (flag_set & config.WEAK_URL_FLAGS) or ("encoded_obfuscation" in flag_set) or ("unreadable" in flag_set):
        return "suspicious"
    return "safe"


def _compute_url_score(flags: list[str], risk_level: str) -> tuple[int, list[dict]]:
    breakdown: list[dict] = []
    raw_total = 0
    for flag in flags:
        pts = URL_FLAG_POINTS.get(flag, 8)
        raw_total += pts
        breakdown.append(
            {
                "indicator": flag,
                "points": pts,
                "reason": URL_FLAG_EXPLANATIONS.get(flag, flag),
            }
        )

    if risk_level == "malicious":
        score = max(70, min(98, raw_total))
    elif risk_level == "suspicious":
        score = max(30, min(69, raw_total))
    else:
        score = 8
        if not breakdown:
            breakdown.append(
                {
                    "indicator": "baseline_heuristic",
                    "points": 8,
                    "reason": "Baseline caution score (Low Risk does not guarantee safety).",
                }
            )
    return score, breakdown


def _unreadable_result(raw_url: str) -> dict:
    return {
        "url": raw_url,
        "scheme": "other",
        "uses_https": False,
        "https_note": "URL scheme could not be verified because the address is unreadable.",
        "flags": ["unreadable"],
        "risk_level": "suspicious",
        "risk_score": 30,
        "score_breakdown": [
            {
                "indicator": "unreadable",
                "points": 30,
                "reason": URL_FLAG_EXPLANATIONS["unreadable"],
            }
        ],
        "explanations": [URL_FLAG_EXPLANATIONS["unreadable"]],
        "recommendations": list(URL_RECOMMENDATIONS["suspicious"]),
        "analysis_source": "heuristic",
        "threat_intel_verified": False,
    }


def analyze_url(raw_url: str) -> dict:
    """Inspect a single URL string using static heuristics only (never opens it)."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        return _unreadable_result(str(raw_url or ""))

    flags: list[str] = []
    parse_target = raw_url if "://" in raw_url else f"http://{raw_url}"

    try:
        parsed = urlsplit(parse_target)
        _ = parsed.port
    except ValueError:
        return _unreadable_result(raw_url)

    scheme = (parsed.scheme or "").lower()
    netloc = parsed.netloc or ""
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""

    uses_https = scheme == "https"
    if uses_https:
        https_note = (
            "Uses HTTPS (encrypted connection). Note: HTTPS alone does NOT prove a website is safe — "
            "phishing sites can also use HTTPS."
        )
    elif scheme == "http":
        flags.append("no_https")
        https_note = (
            "Uses unencrypted HTTP. Information sent to this site is not protected in transit "
            "and may be intercepted or altered."
        )
    else:
        https_note = f"Uses non-standard scheme ({scheme or 'unknown'})."

    if "@" in netloc:
        flags.append("at_symbol")

    if _is_ip_address(host):
        flags.append("ip_host")

    if any(part.startswith("xn--") for part in host.split(".") if part):
        flags.append("punycode")

    if host in config.URL_SHORTENERS or any(host.endswith(f".{s}") for s in config.URL_SHORTENERS):
        flags.append("shortener")

    subdomains, _reg, tld = _split_domain_parts(host)
    sub_count = len([s for s in subdomains.split(".") if s]) if subdomains else 0
    if not _is_ip_address(host) and sub_count > config.MAX_SUBDOMAIN_LEVELS:
        flags.append("many_subdomains")

    if not _is_ip_address(host) and tld:
        base_tld = tld.split(".")[-1]
        if base_tld in config.SUSPICIOUS_TLDS:
            flags.append("suspicious_tld")

    if _has_lookalike_brand(host):
        flags.append("lookalike_brand")

    if _has_suspicious_pattern(raw_url, host, path, query):
        flags.append("suspicious_pattern")

    if _has_encoded_obfuscation(raw_url):
        flags.append("encoded_obfuscation")

    if len(raw_url) > config.LONG_URL_LENGTH:
        flags.append("long_url")

    unique_flags = list(dict.fromkeys(flags))
    risk_level = _classify_url_risk(unique_flags)
    risk_score, score_breakdown = _compute_url_score(unique_flags, risk_level)
    explanations = [URL_FLAG_EXPLANATIONS[f] for f in unique_flags if f in URL_FLAG_EXPLANATIONS]
    if not explanations:
        explanations = [
            "No obvious heuristic warning patterns detected in this link. "
            "Remember that a Low Risk result does not guarantee safety."
        ]

    return {
        "url": raw_url,
        "scheme": scheme or "other",
        "uses_https": uses_https,
        "https_note": https_note,
        "flags": unique_flags,
        "risk_level": risk_level,
        "risk_score": risk_score,
        "score_breakdown": score_breakdown,
        "explanations": explanations,
        "recommendations": list(URL_RECOMMENDATIONS[risk_level]),
        "analysis_source": "heuristic",
        "threat_intel_verified": False,
    }


def analyze_urls(subject: str, body: str) -> tuple[list[dict], bool]:
    """Extract and analyze up to MAX_URLS URLs from subject + body."""
    urls, truncated = extract_urls(subject, body)
    findings = [analyze_url(u) for u in urls]
    return findings, truncated
