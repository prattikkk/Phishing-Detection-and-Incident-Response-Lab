from __future__ import annotations

import argparse
from pathlib import Path
from urllib.parse import urlparse

import pandas as pd

PHISHING_LABELS = {"1", "bad", "phishing", "malicious", "spam", "true", "yes"}
SAFE_LABELS = {"0", "good", "safe", "legitimate", "ham", "false", "no"}


def _normalize_label(value: object) -> str:
    text = str(value or "").strip().lower()
    if text in PHISHING_LABELS:
        return "phishing"
    if text in SAFE_LABELS:
        return "safe"
    return ""


def _clean_text(value: object, limit: int = 1500) -> str:
    text = str(value or "").replace("\r", " ").replace("\n", " ").strip()
    return text[:limit]


def _domain_from_url(url: object) -> str:
    raw = str(url or "").strip()
    if not raw:
        return "unknown.local"

    candidate = raw if "://" in raw else f"http://{raw}"
    parsed = urlparse(candidate)
    domain = parsed.netloc.lower().replace("www.", "").split(":")[0]
    return domain or "unknown.local"


def _limit_rows(dataframe: pd.DataFrame, max_rows: int, seed: int) -> pd.DataFrame:
    if max_rows <= 0 or len(dataframe) <= max_rows:
        return dataframe
    return dataframe.sample(n=max_rows, random_state=seed)


def load_ceas_dataset(path: Path, max_rows: int, seed: int) -> pd.DataFrame:
    frame = pd.read_csv(
        path,
        dtype=str,
        keep_default_na=False,
        on_bad_lines="skip",
        usecols=lambda col: str(col).strip().lower() in {"sender", "subject", "body", "label"},
    )

    frame.columns = [str(col).strip().lower() for col in frame.columns]

    for column in ["sender", "subject", "body", "label"]:
        if column not in frame.columns:
            frame[column] = ""

    frame["label"] = frame["label"].apply(_normalize_label)
    frame = frame[frame["label"] != ""].copy()
    frame = _limit_rows(frame, max_rows=max_rows, seed=seed)
    frame = frame.reset_index(drop=True)

    normalized = pd.DataFrame(
        {
            "id": [f"CEAS-{index + 1:07d}" for index in range(len(frame))],
            "sender": frame["sender"].apply(_clean_text),
            "subject": frame["subject"].apply(_clean_text),
            "body": frame["body"].apply(lambda value: _clean_text(value, limit=3000)),
            "urls": "",
            "has_attachment": False,
            "label": frame["label"],
            "source": "ceas_08",
        }
    )

    return normalized


def load_web_dataset(path: Path, max_good_rows: int, max_bad_rows: int) -> pd.DataFrame:
    selected_parts: list[pd.DataFrame] = []
    good_count = 0
    bad_count = 0

    for chunk in pd.read_csv(
        path,
        dtype=str,
        keep_default_na=False,
        on_bad_lines="skip",
        chunksize=50000,
        usecols=lambda col: str(col).strip().lower() in {"url", "content", "label", "https", "who_is", "tld"},
    ):
        chunk.columns = [str(col).strip().lower() for col in chunk.columns]

        for column in ["url", "content", "label", "https", "who_is", "tld"]:
            if column not in chunk.columns:
                chunk[column] = ""

        chunk["label"] = chunk["label"].apply(_normalize_label)

        bad_rows = chunk[chunk["label"] == "phishing"].copy()
        if max_bad_rows > 0:
            bad_remaining = max_bad_rows - bad_count
            if bad_remaining <= 0:
                bad_rows = bad_rows.iloc[0:0]
            else:
                bad_rows = bad_rows.head(bad_remaining)
        bad_count += len(bad_rows)

        good_rows = chunk[chunk["label"] == "safe"].copy()
        if max_good_rows > 0:
            good_remaining = max_good_rows - good_count
            if good_remaining <= 0:
                good_rows = good_rows.iloc[0:0]
            else:
                good_rows = good_rows.head(good_remaining)
        good_count += len(good_rows)

        selected = pd.concat([bad_rows, good_rows], ignore_index=True)
        if not selected.empty:
            selected_parts.append(selected)

        if (max_bad_rows <= 0 or bad_count >= max_bad_rows) and (max_good_rows <= 0 or good_count >= max_good_rows):
            break

    if not selected_parts:
        return pd.DataFrame(columns=["id", "sender", "subject", "body", "urls", "has_attachment", "label", "source"])

    frame = pd.concat(selected_parts, ignore_index=True)
    frame = frame[frame["label"] != ""].reset_index(drop=True)

    body_text = (
        frame["content"].apply(lambda value: _clean_text(value, limit=2000))
        + " "
        + "https_flag="
        + frame["https"].apply(_clean_text)
        + " whois="
        + frame["who_is"].apply(_clean_text)
        + " tld="
        + frame["tld"].apply(_clean_text)
    )

    normalized = pd.DataFrame(
        {
            "id": [f"WEB-{index + 1:07d}" for index in range(len(frame))],
            "sender": frame["url"].apply(lambda url: f"web-intel@{_domain_from_url(url)}"),
            "subject": frame["url"].apply(lambda url: f"Webpage IOC sample: {_clean_text(url, limit=120)}"),
            "body": body_text,
            "urls": frame["url"].apply(_clean_text),
            "has_attachment": False,
            "label": frame["label"],
            "source": "webpages_classification",
        }
    )

    return normalized


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Normalize CEAS and web classification datasets into phishing lab schema")
    parser.add_argument("--ceas-path", required=True, help="Path to CEAS_08.csv")
    parser.add_argument("--web-path", required=True, help="Path to Webpages_Classification_test_data.csv")
    parser.add_argument("--output", default="data/external_combined.csv", help="Output CSV path")
    parser.add_argument("--max-ceas", type=int, default=0, help="Maximum CEAS rows to include (0 for all)")
    parser.add_argument("--max-web-good", type=int, default=30000, help="Maximum web safe rows (0 for all)")
    parser.add_argument("--max-web-bad", type=int, default=0, help="Maximum web phishing rows (0 for all)")
    parser.add_argument("--seed", type=int, default=42, help="Random seed for CEAS down-sampling")
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    ceas_path = Path(args.ceas_path)
    web_path = Path(args.web_path)
    output_path = Path(args.output)

    ceas_df = load_ceas_dataset(ceas_path, max_rows=int(args.max_ceas), seed=int(args.seed))
    web_df = load_web_dataset(
        web_path,
        max_good_rows=int(args.max_web_good),
        max_bad_rows=int(args.max_web_bad),
    )

    combined = pd.concat([ceas_df, web_df], ignore_index=True)
    combined = combined.sample(frac=1.0, random_state=int(args.seed)).reset_index(drop=True)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    combined.to_csv(output_path, index=False)

    print("Dataset preparation complete.")
    print(f"Output: {output_path}")
    print(f"Rows written: {len(combined)}")
    print(f"CEAS rows: {len(ceas_df)}")
    print(f"WEB rows: {len(web_df)}")

    label_counts = combined["label"].value_counts()
    safe_count = int(label_counts.get("safe", 0))
    phishing_count = int(label_counts.get("phishing", 0))
    print(f"Safe rows: {safe_count}")
    print(f"Phishing rows: {phishing_count}")


if __name__ == "__main__":
    main()
