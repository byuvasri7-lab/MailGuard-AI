"""Email text classifier service backed by the trained scikit-learn Pipeline."""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional

import joblib
import numpy as np

from services.preprocessing import clean_text

logger = logging.getLogger(__name__)


class EmailClassifier:
    def __init__(self, model_path: Path):
        self.model_path = Path(model_path)
        self.pipeline = None
        self.load()

    def load(self) -> bool:
        """Load the saved pipeline if present. Never raises on missing file."""
        if not self.model_path.exists():
            logger.warning("Model file not found at %s (API /scan will return 503).", self.model_path)
            self.pipeline = None
            return False
        try:
            self.pipeline = joblib.load(self.model_path)
            logger.info("Loaded MailGuard AI pipeline from %s", self.model_path)
            return True
        except Exception:
            logger.exception("Failed to load model pipeline from %s", self.model_path)
            self.pipeline = None
            return False

    @property
    def is_loaded(self) -> bool:
        return self.pipeline is not None

    def predict(self, subject: str, body: str) -> tuple[str, float, list[str]]:
        """Predict class, probability confidence, and real top influential terms."""
        if self.pipeline is None:
            raise RuntimeError("Model is not loaded.")

        combined = clean_text(f"{subject or ''} {body or ''}")
        probs = self.pipeline.predict_proba([combined])[0]
        classes = list(self.pipeline.named_steps["clf"].classes_)
        best_idx = int(np.argmax(probs))
        prediction = str(classes[best_idx])
        confidence = round(float(probs[best_idx]), 4)
        terms = self.top_terms(combined, best_idx, limit=5)
        return prediction, confidence, terms

    def top_terms(self, cleaned_text: str, class_idx: int, limit: int = 5) -> list[str]:
        """Return real influential terms contributing positively to the predicted class."""
        try:
            vectorizer = self.pipeline.named_steps["tfidf"]
            clf = self.pipeline.named_steps["clf"]
            vec = vectorizer.transform([cleaned_text])
            feature_names = vectorizer.get_feature_names_out()
            coefs = clf.coef_[class_idx]

            # Contribution = tf-idf weight * linear model coefficient
            row = vec.tocoo()
            scored = []
            for col_idx, val in zip(row.col, row.data):
                term = str(feature_names[col_idx])
                if term.startswith("__") and term.endswith("__"):
                    continue
                contrib = float(val * coefs[col_idx])
                if contrib > 0:
                    scored.append((contrib, term))
            scored.sort(key=lambda item: item[0], reverse=True)
            return [term for _, term in scored[:limit]]
        except Exception:
            return []


_classifier_instance: Optional[EmailClassifier] = None


def get_classifier(model_path: Path) -> EmailClassifier:
    global _classifier_instance
    if _classifier_instance is None or _classifier_instance.model_path != Path(model_path):
        _classifier_instance = EmailClassifier(model_path)
    return _classifier_instance
