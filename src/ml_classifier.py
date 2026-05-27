from __future__ import annotations

import math
import re
from collections import Counter
from typing import Optional

import pandas as pd

POSITIVE_LABELS = {"phishing", "malicious", "1", "true", "yes", "spam"}
NEGATIVE_LABELS = {"safe", "legitimate", "ham", "0", "false", "no"}
TOKEN_REGEX = re.compile(r"[a-zA-Z]{3,}")

STOPWORDS = {
    "the",
    "and",
    "for",
    "with",
    "that",
    "this",
    "your",
    "from",
    "have",
    "will",
    "please",
    "you",
    "are",
    "our",
    "now",
    "into",
    "was",
    "not",
    "all",
    "can",
    "but",
    "has",
    "new",
}


def _normalize_labels(label_series: pd.Series) -> Optional[pd.Series]:
    normalized = label_series.fillna("").astype(str).str.strip().str.lower()

    mapped = pd.Series(index=normalized.index, dtype="float")
    mapped[normalized.isin(POSITIVE_LABELS)] = 1.0
    mapped[normalized.isin(NEGATIVE_LABELS)] = 0.0
    mapped = mapped.dropna()

    if mapped.empty or mapped.nunique() < 2:
        return None

    return mapped.astype(int)


def _build_text_series(df: pd.DataFrame) -> pd.Series:
    subject_series = df["subject"] if "subject" in df.columns else pd.Series("", index=df.index)
    body_series = df["body"] if "body" in df.columns else pd.Series("", index=df.index)
    return (
        subject_series.fillna("").astype(str).str.lower()
        + " "
        + body_series.fillna("").astype(str).str.lower()
    )


def _score_with_sklearn(text_series: pd.Series, labels: pd.Series) -> Optional[pd.Series]:
    try:
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.linear_model import LogisticRegression
    except Exception:
        return None

    train_index = labels.index
    vectorizer = TfidfVectorizer(max_features=1200, ngram_range=(1, 2), stop_words="english")
    x_train = vectorizer.fit_transform(text_series.loc[train_index])

    model = LogisticRegression(max_iter=1000, class_weight="balanced")
    model.fit(x_train, labels)

    x_all = vectorizer.transform(text_series)
    phishing_probability = model.predict_proba(x_all)[:, 1]

    return pd.Series((phishing_probability * 100).round(2), index=text_series.index, name="ml_risk_score")


def _tokenize(text: str) -> list[str]:
    tokens = [token.lower() for token in TOKEN_REGEX.findall(text)]
    return [token for token in tokens if token not in STOPWORDS]


def _score_with_naive_bayes(text_series: pd.Series, labels: pd.Series) -> Optional[pd.Series]:
    class_doc_counts = Counter(labels.astype(int).tolist())
    if class_doc_counts[0] == 0 or class_doc_counts[1] == 0:
        return None

    word_counts = {0: Counter(), 1: Counter()}
    total_words = {0: 0, 1: 0}
    vocab_counter: Counter[str] = Counter()

    for row_index in labels.index:
        tokens = _tokenize(str(text_series.loc[row_index]))
        label = int(labels.loc[row_index])
        if not tokens:
            continue

        word_counts[label].update(tokens)
        total_words[label] += len(tokens)
        vocab_counter.update(tokens)

    if not vocab_counter:
        return None

    vocab = {token for token, count in vocab_counter.items() if count >= 2}
    if len(vocab) < 20:
        vocab = set(vocab_counter.keys())

    vocab_size = max(len(vocab), 1)
    total_docs = class_doc_counts[0] + class_doc_counts[1]
    priors = {
        0: class_doc_counts[0] / total_docs,
        1: class_doc_counts[1] / total_docs,
    }

    def probability_phishing(tokens: list[str]) -> float:
        log_probabilities = {}
        for label in (0, 1):
            denominator = total_words[label] + vocab_size
            log_prob = math.log(priors[label] + 1e-9)
            for token in tokens:
                if token not in vocab:
                    continue
                token_count = word_counts[label].get(token, 0)
                log_prob += math.log((token_count + 1) / denominator)
            log_probabilities[label] = log_prob

        log_odds = max(min(log_probabilities[1] - log_probabilities[0], 60), -60)
        return 1.0 / (1.0 + math.exp(-log_odds))

    scores = []
    for text in text_series:
        tokens = _tokenize(str(text))
        if not tokens:
            scores.append(round(priors[1] * 100, 2))
            continue
        scores.append(round(probability_phishing(tokens) * 100, 2))

    return pd.Series(scores, index=text_series.index, name="ml_risk_score")


def train_and_score(df: pd.DataFrame) -> Optional[pd.Series]:
    if "label" not in df.columns:
        return None

    labels = _normalize_labels(df["label"])
    if labels is None:
        return None

    text_series = _build_text_series(df)

    sklearn_scores = _score_with_sklearn(text_series, labels)
    if sklearn_scores is not None:
        return sklearn_scores

    return _score_with_naive_bayes(text_series, labels)
