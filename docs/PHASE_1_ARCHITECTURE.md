# Phase 1 — Architecture, Data Flow & Database Design

## 1. Abstract & Problem Statement
Email remains one of the primary vectors for spam and credential-stealing phishing attacks. Non-technical users often struggle to tell an urgent legitimate message apart from a deceptive one, while built-in mail filters rarely explain *why* a message was flagged. **MailGuard AI** is a calm, explainable Android application backed by a Python Flask REST API and a three-class (`safe`, `spam`, `phishing`) TF-IDF + Logistic Regression pipeline paired with static heuristic URL inspection.

## 2. Objectives
1. Classify pasted email text as **Safe** (*"No obvious threats found"*), **Spam**, or **Phishing**.
2. Inspect extracted URLs statically for suspicious patterns **without ever fetching or opening them**.
3. Present risk level (colour + icon + label), model confidence, plain-language reasons, and recommended actions.
4. Maintain a privacy-conscious scan history (masked subject & 60-char preview; never the full body).
5. Provide offline Security Awareness tip cards with realistic examples.

## 3. Scope
- **In scope:** Manual pasted/typed email scanning, 3-class ML classification, static URL heuristics (max 20 links), scan history with filtering/pagination, dashboard statistics, offline awareness tips.
- **Out of scope:** Mailbox OAuth integration (Gmail/Outlook), attachment/image scanning, link sandboxing, automatic deletion/blocking, user accounts (demo mode), multi-language/iOS release.

## 4. System Architecture

```mermaid
flowchart LR
  User["User (Android Phone)"] --> App["Flutter App (Material 3)"]
  App -->|"JSON over REST (HTTP debug / HTTPS prod)"| API["Flask API (routes/api.py)"]
  API --> Val["Validator & Rate Limiter"]
  Val --> Clf["TF-IDF + Logistic Regression (.joblib)"]
  Val --> URL["Static URL Analyzer (8 Rules)"]
  Clf --> Risk["Risk Engine & Reason Builder"]
  URL --> Risk
  Risk --> Mask["Privacy Masking (DR-01, DR-02)"]
  Mask --> DB[("SQLite (scan_history)")]
  Risk --> App
```

## 5. Database Design (SQLite)

- `email_samples(id PK, subject, body, label)` — holds synthetic/training samples only.
- `scan_history(id PK, subject, preview, prediction, risk_level, confidence, reasons JSON, urls JSON, created_at ISO-8601)` — stores masked results only. Parameterised queries enforced everywhere (`DR-03`).

## 6. Risk Rules (SRS 9.2)
1. **High** (`#B91C1C` + shield-cross icon): `prediction == "phishing"` OR any strong URL flag (`ip_host`, `at_symbol`, `lookalike_brand`, `punycode`).
2. **Suspicious** (`#B45309` + warning icon): `prediction == "spam"` OR any weak URL flag (`shortener`, `many_subdomains`, `no_https`, `long_url`) OR `confidence < 0.60`.
3. **Low** (`#1B7F3B` + check-shield icon): Otherwise — worded as *"No obvious threats found"*.

## 7. Security & Privacy Controls
- Static URL analysis only (never makes outbound HTTP requests).
- All inputs validated by type and length (`300` subject, `10,000` body, `64 KB` request cap).
- Rate limiting (`30` scans/minute/IP).
- No email bodies in server logs or SQLite `scan_history`.
- Debug mode off outside dev (`FLASK_DEBUG=0`); secrets in environment variables.
- **Demo Notice:** Shared history without accounts is for demo use only. Production deployment requires HTTPS and per-user authentication.
