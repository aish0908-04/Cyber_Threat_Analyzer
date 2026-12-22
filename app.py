from pathlib import Path
from datetime import datetime, timezone
import json
import sqlite3
from contextlib import contextmanager

import joblib
from flask import Flask, render_template, request, jsonify
from scipy.sparse import csr_matrix, hstack

from features import url_features, inspect_url, analyse_password

app = Flask(__name__)
BASE_DIR = Path(__file__).resolve().parent
MODEL_DIR = BASE_DIR / "models"
MODEL_PATH = MODEL_DIR / "phishing_model.joblib"
METRICS_PATH = MODEL_DIR / "metrics.json"
DATASET_PATH = BASE_DIR / "dataset" / "emails.json"
DB_PATH = BASE_DIR / "data" / "security_events.db"


@contextmanager
def db_connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def init_db():
    with db_connect() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            event_type TEXT NOT NULL,
            outcome TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            note TEXT NOT NULL
        )""")


def log_event(event_type, outcome, score, level, note):
    # Deliberately store only event metadata. Never store email text or passwords.
    with db_connect() as con:
        con.execute(
            "INSERT INTO events(created_at,event_type,outcome,risk_score,risk_level,note) VALUES(?,?,?,?,?,?)",
            (datetime.now(timezone.utc).isoformat(timespec="seconds"), event_type,
             outcome, int(score), level, note[:180])
        )


def ensure_model():
    if not MODEL_PATH.exists() or not METRICS_PATH.exists():
        from train_model import train
        train()


def read_metrics():
    if METRICS_PATH.exists():
        return json.loads(METRICS_PATH.read_text(encoding="utf-8"))
    return {"accuracy": 0, "precision": 0, "recall": 0, "f1_score": 0,
            "confusion_matrix": [[0, 0], [0, 0]], "training_samples": 0, "test_samples": 0}


def classify_email(subject, body):
    ensure_model()
    text = (subject + " " + body).strip()
    bundle = joblib.load(MODEL_PATH)
    text_matrix = bundle["vectorizer"].transform([text])
    numeric_matrix = csr_matrix([url_features(text)])
    features = hstack([text_matrix, numeric_matrix]).tocsr()
    model = bundle["model"]
    prediction = str(model.predict(features)[0])
    probabilities = model.predict_proba(features)[0]
    probability_map = {str(label): float(prob) for label, prob in zip(model.classes_, probabilities)}
    phishing = round(probability_map.get("phishing", 0) * 100, 2)
    safe = round(probability_map.get("safe", 0) * 100, 2)
    return {"prediction": prediction, "safe_probability": safe,
            "phishing_probability": phishing,
            "url_indicators": inspect_url_from_text(text),
            "risk_score": round(phishing),
            "risk_level": "High" if phishing >= 70 else "Medium" if phishing >= 40 else "Low"}


def inspect_url_from_text(text):
    import re
    urls = re.findall(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", text or "", flags=re.I)
    if not urls:
           return []
    try:
        return inspect_url(urls[0].rstrip(".,;:!?)]}"))["indicators"]
    except ValueError:
        return []


@app.route("/")
def index():
    ensure_model()
    dataset_count = len(json.loads(DATASET_PATH.read_text(encoding="utf-8"))) if DATASET_PATH.exists() else 0
    init_db()
    return render_template("index.html", metrics=read_metrics(), dataset_size=dataset_count)


@app.route("/predict", methods=["POST"])
def predict_email():
    data = request.get_json(silent=True) or {}
    subject, body = str(data.get("subject", "")).strip(), str(data.get("body", "")).strip()
    if not subject and not body:
        return jsonify({"error": "Enter an email subject or body."}), 400
    if len(subject) > 500 or len(body) > 20000:
        return jsonify({"error": "Subject or email body exceeds the allowed length."}), 400
    try:
        result = classify_email(subject, body)
    except Exception as exc:
        app.logger.exception("Email classification failed")
        return jsonify({"error": "Email analysis failed. Check the model and dataset setup."}), 500
    log_event("Email", result["prediction"], result["risk_score"], result["risk_level"], "Email content not retained")
    return jsonify(result)


@app.route("/check-url", methods=["POST"])
def check_url():
    data = request.get_json(silent=True) or {}
    try:
        result = inspect_url(str(data.get("url", "")))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    log_event("URL", result["risk_level"], result["risk_score"], result["risk_level"], "URL content not retained")
    return jsonify(result)


@app.route("/check-password", methods=["POST"])
def check_password():
    data = request.get_json(silent=True) or {}
    password = str(data.get("password", ""))
    if not password:
        return jsonify({"error": "Enter a sample password."}), 400
    if not 8 <= len(password) <= 10:
        return jsonify({"error": "Password must be between 8 and 10 characters long."}), 400
    try:
        result = analyse_password(password)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    log_event("Password", result["strength"], 100 - result["score"],
              "Low" if result["strength"] == "Strong" else "Medium" if result["strength"] == "Moderate" else "High",
              "Password value not retained")
    return jsonify(result)


@app.route("/api/summary")
def api_summary():
    init_db()
    with db_connect() as con:
        rows = con.execute("SELECT event_type,risk_level,COUNT(*) AS total FROM events GROUP BY event_type,risk_level").fetchall()
        totals = con.execute("SELECT COUNT(*) AS total, SUM(CASE WHEN risk_level='High' THEN 1 ELSE 0 END) AS high, AVG(risk_score) AS avg_score FROM events").fetchone()
        recent = con.execute("SELECT id,created_at,event_type,outcome,risk_score,risk_level,note FROM events ORDER BY id DESC LIMIT 12").fetchall()
    breakdown = {"Email": {"Low": 0, "Medium": 0, "High": 0}, "URL": {"Low": 0, "Medium": 0, "High": 0}, "Password": {"Low": 0, "Medium": 0, "High": 0}}
    for row in rows:
        breakdown.setdefault(row["event_type"], {})[row["risk_level"]] = row["total"]
    total = totals["total"] or 0
    high = totals["high"] or 0
    return jsonify({"total_scans": total, "high_risk_events": high,
                    "high_risk_rate": round(high / total * 100, 1) if total else 0,
                    "average_risk_score": round(totals["avg_score"] or 0, 1),
                    "breakdown": breakdown, "recent": [dict(row) for row in recent]})


@app.route("/metrics")
def metrics():
    ensure_model()
    return jsonify(read_metrics())



if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)