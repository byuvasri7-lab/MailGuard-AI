# MailGuard AI — AI-Based Spam and Email Threat Detection Platform

A complete, explainable, privacy-conscious Android + Python Flask + scikit-learn platform built from your **SRS v1.0**, **Master Design & Development Prompts**, **Stitch UX Design System**, and **dummy dataset**.

> **Disclaimer:** MailGuard AI provides **guidance only, not a guarantee**. It never fetches or opens suspicious links, and never stores full email bodies, passwords, or OTPs.

## Project Structure

```
app/
├── backend/                  # Flask REST API, SQLite repository, URL analyzer, risk engine, pytest suite
│   ├── app.py                # Application factory & entrypoint
│   ├── config.py             # Limits, thresholds (LOW_CONFIDENCE=0.60), URL rule lists
│   ├── mailguard.db          # Pre-seeded SQLite DB (50 demo scan_history + 600 email_samples)
│   ├── requirements.txt      # Pinned compatible backend dependencies
│   ├── .env.example          # Environment variable template
│   ├── routes/api.py         # GET /health, POST /scan, GET /history, GET /stats
│   ├── services/             # classifier, url_analyzer, risk_engine, masking, validator, rate_limiter, preprocessing
│   ├── database/             # Parameterised SQLite history_repository.py
│   └── tests/                # pytest unit & API contract tests
├── ml/                       # Machine learning pipeline (TF-IDF + Logistic Regression)
│   ├── prepare_data.py       # Merge CSVs, map labels, clean, deduplicate, class balance report
│   ├── train.py              # Stratified 80/20 split, Pipeline CV tuning, metrics, confusion matrix, joblib save
│   ├── models/               # Output folder for mailguard_pipeline.joblib & metrics.json
│   ├── requirements.txt
│   └── README.md             # Public dataset recommendations (SpamAssassin + Nazario)
├── mobile/                   # Flutter Android app (Material 3, Source Sans 3, #0B1F3A navy theme)
│   ├── pubspec.yaml
│   ├── android/app/src/main/AndroidManifest.xml   # INTERNET permission, cleartext OFF
│   ├── android/app/src/debug/AndroidManifest.xml  # Cleartext HTTP allowed for debug builds only
│   ├── lib/
│   │   ├── main.dart
│   │   ├── theme/app_theme.dart
│   │   ├── models/           # scan_result, url_finding, history_item, security_tip
│   │   ├── services/         # api_service (configurable URL), awareness_data (offline tips)
│   │   ├── widgets/          # risk_badge, stat_card, confidence_meter, reason_item, url_item, history_tile, tip_card, error_banner, empty_state
│   │   └── screens/          # splash, main_shell, home, scanner, result, history, history_detail, awareness, about
│   └── test/widget_test.dart
├── data/                     # Provided dummy CSVs, generate_data.py, seed_db.py, mailguard.db
└── docs/
    ├── PHASE_1_ARCHITECTURE.md
    └── INSTALLATION_AND_VIVA.md
```

## Quick Start

### 1. Train a model (demo or real public dataset)
```powershell
cd ml
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python prepare_data.py --inputs ..\data\data\emails.csv --output data_clean.csv --synthetic
python train.py --data data_clean.csv --out models\mailguard_pipeline.joblib --report models\metrics.json
```
> Replace `..\data\data\emails.csv` with your verified public dataset (without `--synthetic`) before reporting final metrics!

### 2. Run Flask backend & tests
```powershell
cd backend
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pytest -v
python app.py
```
Verify: open `http://127.0.0.1:5000/health` → `{"model_loaded": true, "status": "ok"}`.

### 3. Run Flutter Android app
```powershell
cd mobile
flutter pub get
flutter test
flutter run
```
- **Android Emulator** connects to `http://10.0.2.2:5000` by default.
- **Physical Phone** on the same Wi-Fi: open **Home → `(i)` About → Server Connection** and enter `http://<your-pc-ip>:5000`, then tap **Save & Test Connection**.
