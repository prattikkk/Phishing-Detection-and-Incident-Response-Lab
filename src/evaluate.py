from __future__ import annotations

import argparse
from pathlib import Path
from typing import Dict

import pandas as pd


def compute_metrics(detections_path: Path) -> Dict[str, float]:
    df = pd.read_csv(detections_path, keep_default_na=False)

    if "label" not in df.columns or "classification" not in df.columns:
        raise ValueError("Detections file must include 'label' and 'classification' columns")

    y_true = df["label"].astype(str).str.strip().str.lower().eq("phishing")
    y_pred = df["classification"].astype(str).str.strip().str.lower().eq("phishing")

    tp = int((y_true & y_pred).sum())
    fp = int((~y_true & y_pred).sum())
    tn = int((~y_true & ~y_pred).sum())
    fn = int((y_true & ~y_pred).sum())

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    accuracy = (tp + tn) / len(df) if len(df) else 0.0

    return {
        "rows": float(len(df)),
        "tp": float(tp),
        "fp": float(fp),
        "tn": float(tn),
        "fn": float(fn),
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "accuracy": accuracy,
    }


def format_metrics(metrics: Dict[str, float]) -> str:
    return (
        f"rows={int(metrics['rows'])} "
        f"tp={int(metrics['tp'])} fp={int(metrics['fp'])} "
        f"tn={int(metrics['tn'])} fn={int(metrics['fn'])} "
        f"precision={metrics['precision']:.4f} "
        f"recall={metrics['recall']:.4f} "
        f"f1={metrics['f1']:.4f} "
        f"accuracy={metrics['accuracy']:.4f}"
    )


def write_markdown(output_path: Path, run_name: str, metrics: Dict[str, float]) -> None:
    lines = [
        "# Detection Evaluation",
        "",
        f"Run: {run_name}",
        "",
        "| Metric | Value |",
        "|---|---:|",
        f"| Rows | {int(metrics['rows'])} |",
        f"| TP | {int(metrics['tp'])} |",
        f"| FP | {int(metrics['fp'])} |",
        f"| TN | {int(metrics['tn'])} |",
        f"| FN | {int(metrics['fn'])} |",
        f"| Precision | {metrics['precision']:.4f} |",
        f"| Recall | {metrics['recall']:.4f} |",
        f"| F1 | {metrics['f1']:.4f} |",
        f"| Accuracy | {metrics['accuracy']:.4f} |",
    ]
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines), encoding="utf-8")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Evaluate detections output against labeled ground truth")
    parser.add_argument("--detections", required=True, help="Path to detections.csv")
    parser.add_argument("--run-name", default="external", help="Friendly name for this evaluation run")
    parser.add_argument(
        "--output-markdown",
        default="",
        help="Optional output markdown path for writing evaluation summary",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    detections_path = Path(args.detections)

    metrics = compute_metrics(detections_path)
    print(format_metrics(metrics))

    if args.output_markdown:
        write_markdown(Path(args.output_markdown), args.run_name, metrics)
        print(f"Markdown report written: {args.output_markdown}")


if __name__ == "__main__":
    main()
