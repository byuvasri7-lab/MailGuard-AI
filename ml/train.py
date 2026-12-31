"""Training and evaluation script for MailGuard AI.

Builds a TF-IDF + Logistic Regression scikit-learn Pipeline, tunes
hyperparameters with cross-validation on training data ONLY, evaluates on
an unseen stratified 20% test split, inspects influential terms, and saves
the pipeline with joblib.

Usage:
  python train.py --data data_clean.csv --out models/mailguard_pipeline.joblib
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
)
from sklearn.model_selection import GridSearchCV, StratifiedKFold, train_test_split
from sklearn.pipeline import Pipeline

RANDOM_SEED = 42
CLASSES = ["safe", "spam", "phishing"]


def print_top_terms(pipeline: Pipeline, top_k: int = 12) -> None:
    vectorizer: TfidfVectorizer = pipeline.named_steps["tfidf"]
    clf: LogisticRegression = pipeline.named_steps["clf"]
    feature_names = np.array(vectorizer.get_feature_names_out())

    print("\nTop influential terms per class (inspect for leakage/artifacts):")
    for idx, cls in enumerate(clf.classes_):
        coefs = clf.coef_[idx]
        top_idx = np.argsort(coefs)[-top_k:][::-1]
        terms = ", ".join(f"{feature_names[i]} ({coefs[i]:.2f})" for i in top_idx)
        print(f"  {cls:10s}: {terms}")


def train(data_path: Path, model_out: Path, report_out: Path) -> None:
    if not data_path.exists():
        raise FileNotFoundError(f"Prepared dataset not found: {data_path}")

    df = pd.read_csv(data_path, encoding="utf-8")
    required_cols = {"combined_text", "label"}
    if not required_cols.issubset(df.columns):
        raise ValueError(f"Expected columns {required_cols} in {data_path}")

    df = df.dropna(subset=["combined_text", "label"]).copy()
    is_synthetic = bool(df["is_synthetic"].any()) if "is_synthetic" in df.columns else False

    X = df["combined_text"].astype(str).values
    y = df["label"].astype(str).values

    # MLR-04: Stratified 80/20 split with fixed random seed BEFORE fitting TF-IDF
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=RANDOM_SEED, stratify=y
    )
    print(f"Split complete: train={len(X_train)}, test={len(X_test)} (stratified, seed={RANDOM_SEED})")

    # MLR-05 & MLR-06: TF-IDF inside Pipeline + balanced class weights
    pipeline = Pipeline(
        [
            (
                "tfidf",
                TfidfVectorizer(
                    ngram_range=(1, 2),
                    min_df=2,
                    max_features=20000,
                    sublinear_tf=True,
                ),
            ),
            (
                "clf",
                LogisticRegression(
                    class_weight="balanced",
                    max_iter=1000,
                    random_state=RANDOM_SEED,
                ),
            ),
        ]
    )

    # MLR-07: Cross-validation tuning on training data ONLY
    param_grid = {
        "tfidf__ngram_range": [(1, 1), (1, 2)],
        "clf__C": [0.5, 1.0, 2.0, 5.0],
    }
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=RANDOM_SEED)
    search = GridSearchCV(
        pipeline,
        param_grid=param_grid,
        scoring="f1_macro",
        cv=cv,
        n_jobs=-1,
        refit=True,
    )
    search.fit(X_train, y_train)
    best_model: Pipeline = search.best_estimator_
    print(f"\nBest CV params: {search.best_params_}")
    print(f"Best CV macro-F1: {search.best_score_:.4f}")

    # MLR-08: Evaluate on unseen test split
    y_pred = best_model.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    macro_f1 = f1_score(y_test, y_pred, average="macro")
    labels_order = [c for c in CLASSES if c in set(y)]
    cm = confusion_matrix(y_test, y_pred, labels=labels_order)
    report_dict = classification_report(
        y_test, y_pred, labels=labels_order, output_dict=True, zero_division=0
    )

    print("\n=== Unseen Test Set Evaluation ===")
    print(f"Accuracy : {acc:.4f}")
    print(f"Macro F1 : {macro_f1:.4f}")
    print("\nPer-class report:")
    print(classification_report(y_test, y_pred, labels=labels_order, zero_division=0))
    print(f"Confusion Matrix (rows=true, cols=pred) labels={labels_order}:")
    print(cm)

    if is_synthetic:
        print(
            "\n[WARNING] This run used SYNTHETIC data. Scores are artificially inflated "
            "and MUST NOT be reported as final model performance (MLR-10)."
        )
    elif acc >= 0.99:
        print(
            "\n[WARNING] Accuracy >= 99%! Inspect top terms and source distributions "
            "for possible data leakage or template overfitting."
        )

    print_top_terms(best_model)

    # Save versioned pipeline and metadata
    model_out.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(best_model, model_out)

    metadata = {
        "model_version": "1.0.0",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "random_seed": RANDOM_SEED,
        "train_size": int(len(X_train)),
        "test_size": int(len(X_test)),
        "is_synthetic": is_synthetic,
        "classes": list(best_model.named_steps["clf"].classes_),
        "best_params": {k: str(v) if isinstance(v, tuple) else v for k, v in search.best_params_.items()},
        "cv_macro_f1": round(float(search.best_score_), 4),
        "test_accuracy": round(float(acc), 4),
        "test_macro_f1": round(float(macro_f1), 4),
        "classification_report": report_dict,
        "confusion_matrix": {"labels": labels_order, "matrix": cm.tolist()},
    }
    report_out.parent.mkdir(parents=True, exist_ok=True)
    report_out.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    print(f"\nSaved pipeline to : {model_out}")
    print(f"Saved metrics to  : {report_out}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Train MailGuard AI classifier.")
    parser.add_argument("--data", default=Path("data_clean.csv"), type=Path)
    parser.add_argument(
        "--out",
        default=Path("models/mailguard_pipeline.joblib"),
        type=Path,
    )
    parser.add_argument(
        "--report",
        default=Path("models/metrics.json"),
        type=Path,
    )
    args = parser.parse_args()
    train(args.data, args.out, args.report)


if __name__ == "__main__":
    main()
