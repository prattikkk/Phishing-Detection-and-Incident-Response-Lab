# Guided Learning Path: Phishing Detection and Incident Response Lab

This guide follows your five required project steps and explains what to do, why it matters, and what to observe.

## Step 1: Collect Sample Data

### What to do

1. Start with the included dataset: `data/sample_emails.csv`.
2. Add external phishing + legitimate email samples from public sources.
3. Normalize all data into one CSV schema:
   - id, sender, subject, body, urls, has_attachment, label

### Use your current datasets

Run this command to normalize and combine:

```powershell
python -m src.prepare_data --ceas-path "CEAS_08.csv/CEAS_08.csv" --web-path "Webpages_Classification_test_data.csv/Webpages_Classification_test_data.csv" --output data/external_combined.csv --max-web-good 30000
```

What this does:

- Maps CEAS labels: `1 -> phishing`, `0 -> safe`
- Maps web labels: `bad -> phishing`, `good -> safe`
- Converts web rows into URL-centric phishing records compatible with the same pipeline schema

Then use the combined file in detection:

```powershell
python -m src.pipeline --input data/external_combined.csv --output-dir reports/external --threshold 55 --use-ml
```

### Good public sources to explore

- Enron Email Dataset (legitimate communication examples)
- Kaggle phishing email datasets
- UCI phishing websites datasets (useful for URL patterns)

### What you learn

- Threat data handling hygiene
- IOC basics (sender domains, URLs, attachment clues)
- Why consistent schema matters in detection pipelines

### Practice checkpoint

- Can you explain why mixed safe + phishing samples are required before model training?

## Step 2: Define Phishing Indicators

### What to do

Review and tweak rule indicators in `src/indicators.py`:

- suspicious_sender_domain
- weird_subject_line
- urgent_language
- url_mismatch
- shortened_url
- attachment_or_fake_file
- fake_login_page

### What to learn

- Common social engineering patterns
- How attacker intent appears in message metadata and language
- Trade-off between detection coverage and false positives

### Practice checkpoint

- Increase one indicator weight and rerun. What changed in final risk scores?

## Step 3: Build Detection

### What to do

1. Run rules-only pipeline:

```powershell
python -m src.pipeline --input data/sample_emails.csv --output-dir reports --threshold 55
```

2. Run with ML enabled:

```powershell
python -m src.pipeline --input data/sample_emails.csv --output-dir reports --threshold 55 --use-ml
```

### What to learn

- Rule-based systems are explainable and fast to tune
- ML can generalize language patterns but depends heavily on quality labels
- Blended scoring can improve prioritization
- This lab uses scikit-learn when available and falls back to a built-in Naive Bayes model otherwise

### Practice checkpoint

- Compare `rule_risk_score` and `ml_risk_score` in `reports/detections.csv`.

### Optional evaluation checkpoint

Run quantitative evaluation on labeled detections:

```powershell
python -m src.evaluate --detections reports/external_t30/detections.csv --run-name external_t30 --output-markdown reports/external_t30/evaluation.md
```

Then review precision, recall, F1, and accuracy to justify your threshold choice.

## Step 4: Add Response Workflow

### What to do

Inspect generated alerts in `reports/alerts.json`.

Each alert contains:

- alert_id
- risk_score
- suspicious indicators
- suggested_actions
- user_notification_draft

### What to learn

- Incident response handoff structure
- Analyst-oriented triage artifacts
- Clear communication under pressure

### Practice checkpoint

- Pick one alert and write a 5-line analyst case note from it.

## Step 5: Map to MITRE ATT&CK

### What to do

Review mappings generated in alerts and in `reports/response_report.md`.

Current mapping examples include:

- T1566.001 Spearphishing Attachment
- T1566.002 Spearphishing Link
- T1056.003 Web Portal Capture
- T1204.001 Malicious Link
- T1204.002 Malicious File

### What to learn

- Tactic-to-technique thinking
- Standardized threat communication
- SOC documentation style expected in interviews and jobs

### Practice checkpoint

- For one alert, explain why each ATT&CK technique was mapped.

## Suggested Mini-Experiments

1. Raise threshold from 55 to 70 and measure alert volume reduction.
2. Add 20 custom email samples and re-run ML mode.
3. Add one new indicator (for example, suspicious reply-to mismatch).
4. Track false positives and propose a tuning plan.

## Final Deliverable (Resume)

Use this format in your project summary:

"Built a phishing detection and incident response lab that scored email risk using rule-based indicators and optional ML, generated SOC alert artifacts, and mapped findings to MITRE ATT&CK for analyst-ready reporting."
