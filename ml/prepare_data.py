"""Dataset preparation script for MailGuard AI.

Merges one or more labelled CSV files into a clean, de-duplicated dataset
ready for stratified splitting and training.

Expected CSV columns: subject (optional), body (required), label (required)
Allowed labels (case-insensitive, mapped automatically):
  safe     <- safe, ham, legit, legitimate, normal, 0
  spam     <- spam, junk, promo, promotional, 1
  phishing <- phishing, phish, fraud, scam, 2

Usage:
  python prepare_data.py --inputs ../data/data/emails.csv --output data_clean.csv --synthetic
"""
from __future__ import annotations

import argparse
import html
import re
from pathlib import Path
from typing import Iterable

import pandas as pd

LABEL_MAP = {
    "safe": "safe",
    "ham": "safe",
    "legit": "safe",
    "legitimate": "safe",
    "normal": "safe",
    "0": "safe",
    "spam": "spam",
    "junk": "spam",
    "promo": "spam",
    "promotional": "spam",
    "1": "spam",
    "phishing": "phishing",
    "phish": "phishing",
    "fraud": "phishing",
    "scam": "phishing",
    "2": "phishing",
}

TAG_RE = re.compile(r"<[^>]+>")
URL_RE = re.compile(r"(?:https?://|www\.)\S+", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
LONG_NUM_RE = re.compile(r"\b\d{4,}\b")
WS_RE = re.compile(r"\s+")


def clean_text(text: str) -> str:
    """Shared normalisation used in BOTH training and backend inference (MLR-01, MLR-02)."""
    if not isinstance(text, str):
        return ""
    value = html.unescape(text)
    value = TAG_RE.sub(" ", value)
    value = value.lower()
    value = URL_RE.sub(" __url__ ", value)
    value = EMAIL_RE.sub(" __email__ ", value)
    value = LONG_NUM_RE.sub(" __num__ ", value)
    value = WS_RE.sub(" ", value).strip()
    return value


def load_and_merge(paths: Iterable[Path]) -> pd.DataFrame:
    frames = []
    for path in paths:
        if not path.exists():
            raise FileNotFoundError(f"Input file not found: {path}")
        df = pd.read_csv(path, encoding="utf-8")
        cols = {c.lower().strip(): c for c in df.columns}
        if "body" not in cols or "label" not in cols:
            raise ValueError(
                f"{path} must contain 'body' and 'label' columns (found: {list(df.columns)})"
            )
        normalized = pd.DataFrame(
            {
                "subject": df[cols["subject"]].fillna("").astype(str) if "subject" in cols else "",
                "body": df[cols["body"]].fillna("").astype(str),
                "label_raw": df[cols["label"]].astype(str).str.strip().str.lower(),
                "source": path.name,
            }
        )
        frames.append(normalized)
    if not frames:
        raise ValueError("No input CSV files provided.")
    return pd.concat(frames, ignore_index=True)


def prepare(input_paths: list[Path], output_path: Path, is_synthetic: bool = False) -> pd.DataFrame:
    raw = load_and_merge(input_paths)
    print(f"Loaded {len(raw)} raw rows from {len(input_paths)} file(s).")

    raw["label"] = raw["label_raw"].map(LABEL_MAP)
    unmapped = raw["label"].isna().sum()
    if unmapped:
        bad_vals = sorted(raw.loc[raw["label"].isna(), "label_raw"].unique().tolist())
        print(f"Dropping {unmapped} row(s) with unmapped labels: {bad_vals}")
        raw = raw.dropna(subset=["label"]).copy()

    raw["combined_text"] = (raw["subject"].str.strip() + " " + raw["body"].str.strip()).map(clean_text)

    before_empty = len(raw)
    raw = raw[raw["combined_text"].str.len() > 0].copy()
    print(f"Dropped {before_empty - len(raw)} empty row(s) after cleaning.")

    before_dupes = len(raw)
    raw = raw.drop_duplicates(subset=["combined_text"]).copy()
    print(f"Dropped {before_dupes - len(raw)} duplicate row(s) before splitting (MLR-03).")

    # Leakage warning: check if each class comes from a single file
    if len(input_paths) > 1:
        cross = pd.crosstab(raw["label"], raw["source"])
        print("\nLabel vs source distribution:")
        print(cross)
        if (cross > 0).sum(axis=1).eq(1).all():
            print(
                "\n[WARNING] Each class comes from a single source file! "
                "The model may learn source artifacts (formatting/headers) instead of threats."
            )

    print("\nClass balance:")
    counts = raw["label"].value_counts().sort_index()
    for cls, cnt in counts.items():
        pct = (cnt / len(raw)) * 100
        print(f"  {cls:10s}: {cnt:5d} ({pct:5.1f}%)")

    missing = set(["safe", "spam", "phishing"]) - set(counts.index)
    if missing:
        raise ValueError(f"Missing required class(es): {sorted(missing)}")

    raw["is_synthetic"] = bool(is_synthetic)
    out = raw[["subject", "body", "combined_text", "label", "source", "is_synthetic"]]
    output_path.parent.mkdir(parents=True, exist_ok=True)
    out.to_csv(output_path, index=False, encoding="utf-8")
    print(f"\nSaved cleaned dataset ({len(out)} rows) to: {output_path}")
    if is_synthetic:
        print(
            "[WARNING] Dataset marked SYNTHETIC. Do NOT report metrics from this run "
            "as final model performance (MLR-10 / DR-05)."
        )
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description="Prepare MailGuard AI email dataset.")
    parser.add_argument(
        "--inputs",
        nargs="+",
        required=True,
        type=Path,
        help="One or more labelled CSV files.",
    )
    parser.add_argument(
        "--output",
        default=Path("data_clean.csv"),
        type=Path,
        help="Output cleaned CSV path.",
    )
    parser.add_argument(
        "--synthetic",
        action="store_true",
        help="Flag this dataset as synthetic/demo data.",
    )
    args = parser.parse_args()
    prepare(args.inputs, args.output, is_synthetic=args.synthetic)


if __name__ == "__main__":
    main()
