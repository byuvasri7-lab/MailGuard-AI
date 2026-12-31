# MailGuard AI — ML Pipeline Guide

## Recommended Public Datasets (Verify Availability & Licence Before Use)
You need **three labelled classes**: `safe`, `spam`, and `phishing`.

| Class | Candidate Public Source | Notes |
|---|---|---|
| `safe` (ham) | **SpamAssassin Public Corpus** (`easy_ham`, `hard_ham`) | Verify Apache/public corpus terms on the official Apache SpamAssassin page. |
| `spam` | **SpamAssassin Public Corpus** (`spam`, `spam_2`) | Same source family as ham — reduces cross-corpus leakage. |
| `phishing` | **Nazario Phishing Corpus** (Jose Nazario's public mbox archive) | Verify academic-use terms and extract text safely without clicking links. |

> **Important (MLR-10 / DR-05):** The CSV in `../data/data/emails.csv` is **synthetic dummy data** for testing and app demos only. Its template structure causes artificially high accuracy (~100%). Do **not** report synthetic metrics as final model performance in your project report.

## Run Commands

```powershell
cd ml
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Step 1: Prepare data (use --synthetic when testing with the dummy CSV)
python prepare_data.py --inputs ..\data\data\emails.csv --output data_clean.csv --synthetic

# Step 2: Train and evaluate (saves models\mailguard_pipeline.joblib and models\metrics.json)
python train.py --data data_clean.csv --out models\mailguard_pipeline.joblib --report models\metrics.json
```

## Target Metrics (Acceptance Targets — Not Achieved Results)
| Metric | Target on Unseen Real Test Data |
|---|---|
| Overall accuracy | >= 90% |
| Macro F1-score | >= 0.88 |
| Phishing recall | >= 0.90 |
| Safe-class precision | >= 0.90 |
