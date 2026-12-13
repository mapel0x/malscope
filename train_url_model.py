"""Train and evaluate MalScope's URL phishing model using the UCI PhiUSIIL data."""
import argparse
import csv
import json
from pathlib import Path

import joblib
import numpy as np
import sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline

DATASET_URL = "https://archive.ics.uci.edu/dataset/967/phiusil+phishing+url+dataset"
DATASET_LICENSE = "CC BY 4.0"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--data",
        default="data/training/PhiUSIIL_Phishing_URL_Dataset.csv",
        help="Path to the UCI PhiUSIIL CSV",
    )
    parser.add_argument("--model", default="models/url_phishing.joblib")
    parser.add_argument("--metrics", default="models/url_phishing_metrics.json")
    args = parser.parse_args()

    data_path = Path(args.data)
    urls, groups, labels = [], [], []
    seen_urls = set()
    with data_path.open(newline="", encoding="utf-8") as source:
        for row in csv.DictReader(source):
            url = (row.get("URL") or "").strip()
            domain = (row.get("Domain") or "").lower().strip()
            try:
                raw_label = int(row.get("label", ""))
            except (TypeError, ValueError):
                continue
            if not url or not domain or raw_label not in (0, 1) or url in seen_urls:
                continue
            seen_urls.add(url)
            urls.append(url)
            groups.append(domain)
            labels.append("phishing" if raw_label == 0 else "legitimate")
    urls = np.asarray(urls, dtype=object)
    groups = np.asarray(groups, dtype=object)
    labels = np.asarray(labels, dtype=object)

    splitter = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
    train_idx, test_idx = next(splitter.split(urls, labels, groups))

    model = Pipeline([
        ("url_chars", TfidfVectorizer(
            analyzer="char",
            ngram_range=(3, 5),
            min_df=2,
            max_features=250_000,
            sublinear_tf=True,
            dtype=np.float32,
        )),
        ("classifier", SGDClassifier(
            loss="log_loss",
            alpha=1e-5,
            max_iter=30,
            tol=1e-4,
            class_weight="balanced",
            random_state=42,
            n_jobs=-1,
            average=True,
        )),
    ])

    model.fit(urls[train_idx], labels[train_idx])
    predictions = model.predict(urls[test_idx])
    class_order = ["legitimate", "phishing"]
    report = classification_report(
        labels[test_idx], predictions, labels=class_order, output_dict=True, zero_division=0
    )
    matrix = confusion_matrix(labels[test_idx], predictions, labels=class_order)
    metrics = {
        "dataset": "PhiUSIIL Phishing URL (Website)",
        "dataset_url": DATASET_URL,
        "dataset_license": DATASET_LICENSE,
        "dataset_citation": "Prasad, A. & Chandra, S. (2024), UCI Machine Learning Repository, DOI: 10.1016/j.cose.2023.103545",
        "target": "phishing vs legitimate; label 0 is phishing and label 1 is legitimate",
        "input_feature": "raw URL string only",
        "split": "80/20 GroupShuffleSplit by Domain; random_state=42",
        "rows": int(len(urls)),
        "train_rows": int(len(train_idx)),
        "test_rows": int(len(test_idx)),
        "train_domains": int(len(set(groups[train_idx]))),
        "test_domains": int(len(set(groups[test_idx]))),
        "confusion_matrix_labels": class_order,
        "confusion_matrix": matrix.tolist(),
        "classification_report": report,
        "sklearn_version": sklearn.__version__,
    }

    model_path = Path(args.model)
    metrics_path = Path(args.metrics)
    model_path.parent.mkdir(parents=True, exist_ok=True)
    metrics_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, model_path, compress=3)
    metrics_path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    print(json.dumps({
        "rows": metrics["rows"],
        "train_rows": metrics["train_rows"],
        "test_rows": metrics["test_rows"],
        "test_domains": metrics["test_domains"],
        "classification_report": report,
        "confusion_matrix_labels": class_order,
        "confusion_matrix": matrix.tolist(),
        "model": str(model_path),
        "metrics": str(metrics_path),
    }, indent=2))


if __name__ == "__main__":
    main()
