from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Dict, List, Tuple

import pandas as pd

from src.indicators import analyze_email
from src.ml_classifier import train_and_score
from src.response import build_alert

CORE_COLUMNS = ["id", "sender", "subject", "body", "urls", "has_attachment"]


def _normalize_schema(df: pd.DataFrame) -> pd.DataFrame:
    normalized = df.copy()

    if "id" not in normalized.columns:
        normalized["id"] = [f"msg-{idx + 1:04d}" for idx in range(len(normalized))]

    for column in ["sender", "subject", "body", "urls"]:
        if column not in normalized.columns:
            normalized[column] = ""

    if "has_attachment" not in normalized.columns:
        normalized["has_attachment"] = False

    if "label" not in normalized.columns:
        normalized["label"] = ""

    return normalized


def _build_detection_table(df: pd.DataFrame, threshold: float, use_ml: bool) -> Tuple[pd.DataFrame, bool]:
    working = _normalize_schema(df)

    rule_scores: List[float] = []
    indicator_lists: List[List[str]] = []
    detail_list: List[str] = []

    for _, row in working.iterrows():
        analysis = analyze_email(row.to_dict())
        rule_scores.append(analysis.score)
        indicator_lists.append(analysis.indicators)

        details_text = " | ".join(
            f"{indicator}: {reason}" for indicator, reason in analysis.details.items()
        )
        detail_list.append(details_text)

    detections = working.copy()
    detections["rule_risk_score"] = pd.Series(rule_scores, index=detections.index).round(2)
    detections["indicator_count"] = [len(indicators) for indicators in indicator_lists]
    detections["indicators"] = [";".join(indicators) for indicators in indicator_lists]
    detections["indicator_details"] = detail_list

    ml_enabled = False
    detections["ml_risk_score"] = pd.NA

    if use_ml:
        ml_scores = train_and_score(detections)
        if ml_scores is not None:
            ml_enabled = True
            detections["ml_risk_score"] = ml_scores.round(2)
            detections["final_risk_score"] = (
                0.7 * detections["rule_risk_score"] + 0.3 * detections["ml_risk_score"].astype(float)
            ).round(2)
        else:
            detections["final_risk_score"] = detections["rule_risk_score"]
    else:
        detections["final_risk_score"] = detections["rule_risk_score"]

    detections["classification"] = detections["final_risk_score"].apply(
        lambda score: "phishing" if float(score) >= threshold else "safe"
    )

    return detections, ml_enabled


def _create_alerts(detections: pd.DataFrame, threshold: float) -> List[Dict[str, object]]:
    phishing_rows = detections[detections["classification"] == "phishing"]

    alerts: List[Dict[str, object]] = []
    for _, row in phishing_rows.iterrows():
        indicators = [value for value in str(row.get("indicators", "")).split(";") if value]
        alerts.append(
            build_alert(
                email=row.to_dict(),
                risk_score=float(row["final_risk_score"]),
                indicators=indicators,
                threshold=threshold,
            )
        )

    return alerts


def _write_json(path: Path, payload: object) -> None:
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)


def _summarize_mitre(alerts: List[Dict[str, object]]) -> List[Tuple[str, str, str, int]]:
    summary: Dict[Tuple[str, str, str], int] = {}

    for alert in alerts:
        mappings = alert.get("mitre_attack_mapping", [])
        for item in mappings:
            key = (str(item.get("id", "")), str(item.get("tactic", "")), str(item.get("technique", "")))
            summary[key] = summary.get(key, 0) + 1

    rows = [(key[0], key[1], key[2], count) for key, count in summary.items()]
    rows.sort(key=lambda row: row[0])
    return rows


def _write_markdown_report(
    report_path: Path,
    source_path: Path,
    detections: pd.DataFrame,
    alerts: List[Dict[str, object]],
    threshold: float,
    use_ml: bool,
    ml_enabled: bool,
) -> None:
    total_messages = len(detections)
    phishing_count = int((detections["classification"] == "phishing").sum())
    safe_count = total_messages - phishing_count
    avg_score = round(float(detections["final_risk_score"].mean()), 2) if total_messages else 0.0

    lines: List[str] = [
        "# Phishing Detection Response Report",
        "",
        "## Run Summary",
        f"- Source dataset: {source_path}",
        f"- Total messages analyzed: {total_messages}",
        f"- Phishing flagged: {phishing_count}",
        f"- Safe classified: {safe_count}",
        f"- Detection threshold: {threshold}",
        f"- Average final risk score: {avg_score}",
        f"- ML requested: {'yes' if use_ml else 'no'}",
        f"- ML applied: {'yes' if ml_enabled else 'no'}",
        "",
        "## MITRE ATT&CK Mapping Summary",
    ]

    mitre_rows = _summarize_mitre(alerts)
    if not mitre_rows:
        lines.append("No ATT&CK techniques were mapped because no phishing alerts were generated.")
    else:
        lines.extend(
            [
                "| Technique ID | Tactic | Technique | Alert Count |",
                "|---|---|---|---:|",
            ]
        )
        for technique_id, tactic, technique, count in mitre_rows:
            lines.append(f"| {technique_id} | {tactic} | {technique} | {count} |")

    lines.extend(["", "## Top Alerts"])

    if not alerts:
        lines.append("No phishing alerts were generated in this run.")
    else:
        for alert in alerts[:10]:
            lines.extend(
                [
                    f"### {alert['alert_id']}",
                    f"- Message ID: {alert['message_id']}",
                    f"- Sender: {alert['sender']}",
                    f"- Subject: {alert['subject']}",
                    f"- Risk Score: {alert['risk_score']}",
                    f"- Severity: {alert['severity']}",
                    "- Indicators:",
                ]
            )
            for indicator in alert["suspicious_indicators"]:
                lines.append(f"  - {indicator}")
            lines.append("- Suggested Actions:")
            for action in alert["suggested_actions"]:
                lines.append(f"  - {action}")
            lines.append("")

    report_path.write_text("\n".join(lines), encoding="utf-8")


def run_pipeline(input_path: Path, output_dir: Path, threshold: float, use_ml: bool) -> None:
    dataframe = pd.read_csv(input_path, keep_default_na=False)
    detections, ml_enabled = _build_detection_table(dataframe, threshold=threshold, use_ml=use_ml)
    alerts = _create_alerts(detections, threshold=threshold)

    output_dir.mkdir(parents=True, exist_ok=True)

    detections_path = output_dir / "detections.csv"
    alerts_path = output_dir / "alerts.json"
    report_path = output_dir / "response_report.md"

    detections.to_csv(detections_path, index=False)
    _write_json(alerts_path, alerts)
    _write_markdown_report(
        report_path=report_path,
        source_path=input_path,
        detections=detections,
        alerts=alerts,
        threshold=threshold,
        use_ml=use_ml,
        ml_enabled=ml_enabled,
    )

    print("Pipeline complete.")
    print(f"Detections: {detections_path}")
    print(f"Alerts: {alerts_path}")
    print(f"Report: {report_path}")
    print(f"Messages analyzed: {len(detections)}")
    print(f"Phishing flagged: {int((detections['classification'] == 'phishing').sum())}")
    if use_ml and not ml_enabled:
        print("ML scoring was requested but skipped (missing package or labels).")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Phishing detection and incident response lab pipeline")
    parser.add_argument("--input", required=True, help="Path to input CSV dataset")
    parser.add_argument("--output-dir", default="reports", help="Directory for generated outputs")
    parser.add_argument(
        "--threshold",
        type=float,
        default=55.0,
        help="Risk score threshold for phishing classification",
    )
    parser.add_argument(
        "--use-ml",
        action="store_true",
        help="Enable optional ML score and blend with rule score",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    run_pipeline(
        input_path=Path(args.input),
        output_dir=Path(args.output_dir),
        threshold=float(args.threshold),
        use_ml=bool(args.use_ml),
    )


if __name__ == "__main__":
    main()
