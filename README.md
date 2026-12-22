# Cyber Threat Analyser for Email, URL & Password

**MBA IT – Second Year | Cyber Security Analytics & Risk Management Project**

## Project overview
A local academic web application demonstrating phishing-email classification, explainable URL heuristic screening, password-policy assessment, model evaluation and management-oriented risk reporting. The project uses a JSON file for its internal training dataset.

## Objectives covered
1. Design a dashboard for phishing email detection.
2. Check common cyber threats and URL warning indicators.
3. Display machine-learning performance using a held-out test set.
4. Check password strength using a password-strength analyser.
5. Generate graphical analysis reports.

## Advanced capabilities
- Executive KPI snapshot: accuracy, precision, recall, F1 score, dataset size and test sample count.
- Phishing classification using TF-IDF text features, URL-derived features and Logistic Regression.
- URL screening with explainable indicators and a 0–100 heuristic risk score.
- Password policy assessment with length, character-class, common-pattern and repetition checks.
- SQLite metadata-only activity log and recent analysis table (no report export feature).
- Operational risk charts by risk level and analysis module.
- Management control priorities covering awareness, identity, incident response, governance, vendor controls and measurement.

## Project structure
```text
Cyber_Threat_Analyser_New/
├── app.py
├── features.py
├── train_model.py
├── requirements.txt
├── README.md
├── dataset/
│   └── emails.json
├── templates/
│   └── index.html
├── tests/
├── models/                 # created after model training
└── data/                   # SQLite activity database created at runtime
```

## Windows installation
Open the project folder in VS Code. Open a terminal in that folder and verify that `dir` lists `app.py` and `requirements.txt`.

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe train_model.py
.\.venv\Scripts\python.exe app.py
```

Open `http://127.0.0.1:5000` in your browser. Stop the server with `Ctrl+C`.


```json
[
  {
    "subject": "Urgent account verification",
    "body": "Please verify your account using the link..."
  },
  {
    "subject": "Team meeting agenda",
    "body": "Please review the agenda for our weekly meeting."
  }
]
```

Email subjects and bodies are processed in memory and are not written to the activity database. The application does not provide an audit-report download.

## Academic interpretation and management use
- **Precision** indicates how many emails predicted as phishing were actually phishing in the labelled test set.
- **Recall** indicates how many labelled phishing emails were detected in the test set. In a security context, low recall can mean missed threats.
- **F1 score** balances precision and recall.
- **URL risk score** is a transparent heuristic score, not a probability of compromise.
- The operational dashboard counts assessments made in this local application instance. It is not a live enterprise SOC feed.

Suggested management KPIs for a real organisation include phishing simulation click rate, employee reporting rate, MFA coverage, mean time to triage, mean time to contain, endpoint coverage and overdue high-risk remediation items.

## Important limitations
- The included email dataset is a small demonstration dataset. Its model scores are not evidence of production-grade performance. Replace it with a larger, representative, correctly labelled dataset and use cross-validation, class-balance checks and a separate final test set before making claims.
- The URL module uses local heuristics only. It does not visit URLs, perform DNS/WHOIS lookups or query live reputation services.
- The password module checks basic characteristics only. It is not a password breach checker.
- This is an academic prototype, not a production security product. Do not upload confidential organisational data or enter real passwords.

## Privacy and security design
- Email content is not retained after classification.
- Password values are evaluated in memory and never stored in the SQLite log.
- The audit log stores timestamp, module, outcome, risk score/level and a privacy note only.
- Flask debug mode is disabled and the service binds to localhost.

## Viva / project demonstration flow
1. Explain the problem statement and objectives.
2. Show the executive dashboard and model metrics.
3. Analyse a sample phishing email and explain its predicted class and probability.
4. Test URLs with different warning indicators and discuss the heuristic score.
5. Test a weak and a strong sample password; explain the policy checks.
7. Show the activity log and operational risk charts.
8. Explain limitations, false positives/false negatives, data privacy and recommended organisational controls.
