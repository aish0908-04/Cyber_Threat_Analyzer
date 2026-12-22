from pathlib import Path
import json
import joblib

from scipy.sparse import csr_matrix, hstack
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
)

from features import url_features

BASE_DIR = Path(__file__).resolve().parent
DATASET_PATH = BASE_DIR / "dataset" / "emails.json"
MODEL_DIR = BASE_DIR / "models"

def train():
    if not DATASET_PATH.exists():
        raise FileNotFoundError("Missing dataset/emails.json")

    records = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
    if not isinstance(records, list):
        raise ValueError("Training data must be a JSON array of email objects.")

    cleaned = []
    for item in records:
        if not isinstance(item, dict):
            continue
        label = str(item.get("label", "")).lower().strip()
        if label in {"safe", "phishing"}:
            cleaned.append({
                "subject": str(item.get("subject", "")),
                "body": str(item.get("body", "")),
                "label": label
            })

    if len(cleaned) < 10 or len({x["label"] for x in cleaned}) != 2:
        raise ValueError("Add at least 10 labelled email objects, including safe and phishing examples.")

    texts = [(x["subject"] + " " + x["body"]).strip() for x in cleaned]
    labels = [x["label"] for x in cleaned]
    train_text, test_text, y_train, y_test = train_test_split(
        texts, labels, test_size=0.25, random_state=42, stratify=labels
    )

    vectorizer = TfidfVectorizer(ngram_range=(1, 2), max_features=5000, stop_words="english")
    train_text_features = vectorizer.fit_transform(train_text)
    test_text_features = vectorizer.transform(test_text)
    train_url_features = csr_matrix([url_features(text) for text in train_text])
    test_url_features = csr_matrix([url_features(text) for text in test_text])
    X_train = hstack([train_text_features, train_url_features]).tocsr()
    X_test = hstack([test_text_features, test_url_features]).tocsr()

    model = LogisticRegression(max_iter=1000, class_weight="balanced")
    model.fit(X_train, y_train)
    predictions = model.predict(X_test)

    report = {
        "accuracy": round(accuracy_score(y_test, predictions) * 100, 2),
        "precision": round(precision_score(y_test, predictions, pos_label="phishing", zero_division=0) * 100, 2),
        "recall": round(recall_score(y_test, predictions, pos_label="phishing", zero_division=0) * 100, 2),
        "f1_score": round(f1_score(y_test, predictions, pos_label="phishing", zero_division=0) * 100, 2),
        "confusion_matrix": confusion_matrix(y_test, predictions, labels=["safe", "phishing"]).tolist(),
        "training_samples": len(y_train),
        "test_samples": len(y_test)
    }

    MODEL_DIR.mkdir(exist_ok=True)
    joblib.dump({"vectorizer": vectorizer, "model": model}, MODEL_DIR / "phishing_model.joblib")
    (MODEL_DIR / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("Training completed.")
    print("Test accuracy:", report["accuracy"], "%")
    print("Saved model in:", MODEL_DIR)

if __name__ == "__main__":
    train()
