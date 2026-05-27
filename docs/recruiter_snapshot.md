# Recruiter Snapshot

## Problem Solved

Built a phishing detection and incident response lab that can ingest mixed threat datasets, classify risk, generate SOC-ready alerts, and map incidents to MITRE ATT&CK.

## Why This Stands Out

- End-to-end engineering from raw data ingestion to incident reporting.
- Includes both explainable rules and ML-assisted scoring.
- Produces outputs aligned with analyst workflows, not only model predictions.
- Demonstrates measurable performance with confusion-matrix metrics.

## Quantitative Highlights

- Dataset analyzed: 70,241 records
- Balanced operating point (threshold 30):
  - Precision: 0.9153
  - Recall: 0.9208
  - F1: 0.9181
  - Accuracy: 0.9463

## Security Operations Outputs

- Detection table with indicator-level evidence
- Alert bundle with severity, actions, and user notification draft
- ATT&CK mapping summary for SOC documentation

## Core Skills Demonstrated

- Threat data normalization and IOC handling
- Detection engineering and false-positive tuning
- Feature extraction and classification
- Incident response reporting under triage constraints
- ATT&CK-aligned communication
