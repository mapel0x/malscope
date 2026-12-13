"""Train MalScope's benign/phishing/malware URL model from DeepURLBench."""
import argparse
from collections import Counter
from datetime import datetime
import json
from pathlib import Path
import random

import joblib
import numpy as np
import pyarrow.parquet as pq
import sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.pipeline import Pipeline

DATASET_URL = "https://github.com/deepinstinct-algo/DeepURLBench"
DATASET_LICENSE = "CC BY-NC 4.0"
CLASSES = ("benign", "phishing", "malware")
CUTOFF = datetime(2022, 9, 1)


def keep_reservoir(bucket, count, value, limit, rng):
    count += 1
    if len(bucket) < limit:
        bucket.append(value)
    else:
        index = rng.randrange(count)
        if index < limit:
            bucket[index] = value
    return count


def collect_samples(data_dir, train_limit, test_limit, seed):
    rng = random.Random(seed)
    samples = {
        "train": {label: [] for label in CLASSES},
        "test": {label: [] for label in CLASSES},
    }
    totals = {"train": Counter(), "test": Counter()}
    seen = {"train": Counter(), "test": Counter()}
    parquet_files = sorted(Path(data_dir).glob("*.parquet"))
    if not parquet_files:
        raise FileNotFoundError(f"No Parquet shards found in {data_dir}")

    for file_path in parquet_files:
        parquet = pq.ParquetFile(file_path)
        for batch in parquet.iter_batches(
            columns=["url", "label", "first_seen"], batch_size=65_536
        ):
            urls = batch.column("url").to_pylist()
            labels = batch.column("label").to_pylist()
            dates = batch.column("first_seen").to_pylist()
            for url, raw_label, first_seen in zip(urls, labels, dates):
                label = str(raw_label or "").lower().strip()
                if label not in CLASSES or not url or not isinstance(first_seen, datetime):
                    continue
                split = "train" if first_seen < CUTOFF else "test"
                limit = train_limit if split == "train" else test_limit
                value = str(url).strip()
                if not value:
                    continue
                totals[split][label] += 1
                seen[split][label] = keep_reservoir(
                    samples[split][label], seen[split][label], value, limit, rng
                )

    for split in ("train", "test"):
        missing = [label for label in CLASSES if not samples[split][label]]
        if missing:
            raise ValueError(f"No {split} rows found for class(es): {', '.join(missing)}")
    return samples, totals, len(parquet_files)


def flatten(samples):
    urls, labels = [], []
    for label in CLASSES:
        urls.extend(samples[label])
        labels.extend([label] * len(samples[label]))
    return np.asarray(urls, dtype=object), np.asarray(labels, dtype=object)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", default="data/training/deepurlbench/urls_without_dns")
    parser.add_argument("--model", default="models/url_threat.joblib")
    parser.add_argument("--metrics", default="models/url_threat_metrics.json")
    parser.add_argument("--train-per-class", type=int, default=100_000)
    parser.add_argument("--test-per-class", type=int, default=25_000)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    samples, totals, shard_count = collect_samples(
        args.data_dir, args.train_per_class, args.test_per_class, args.seed
    )
    train_urls, train_labels = flatten(samples["train"])
    test_urls, test_labels = flatten(samples["test"])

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
            random_state=args.seed,
            n_jobs=-1,
            average=True,
        )),
    ])
    model.fit(train_urls, train_labels)
    predictions = model.predict(test_urls)
    report = classification_report(
        test_labels, predictions, labels=list(CLASSES), output_dict=True, zero_division=0
    )
    matrix = confusion_matrix(test_labels, predictions, labels=list(CLASSES))
    metrics = {
        "dataset": "DeepURLBench",
        "dataset_url": DATASET_URL,
        "dataset_license": DATASET_LICENSE,
        "target": list(CLASSES),
        "input_feature": "raw URL string only; DNS signals omitted",
        "temporal_split": "first_seen before 2022-09-01 for training; on/after for testing",
        "downloaded_shards": shard_count,
        "available_rows_by_split_and_class": {
            split: {label: int(totals[split][label]) for label in CLASSES}
            for split in ("train", "test")
        },
        "sampled_rows_by_split_and_class": {
            split: {label: len(samples[split][label]) for label in CLASSES}
            for split in ("train", "test")
        },
        "confusion_matrix_labels": list(CLASSES),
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
        "downloaded_shards": shard_count,
        "available_rows_by_split_and_class": metrics["available_rows_by_split_and_class"],
        "sampled_rows_by_split_and_class": metrics["sampled_rows_by_split_and_class"],
        "classification_report": report,
        "confusion_matrix_labels": list(CLASSES),
        "confusion_matrix": matrix.tolist(),
        "model": str(model_path),
        "metrics": str(metrics_path),
    }, indent=2))


if __name__ == "__main__":
    main()
