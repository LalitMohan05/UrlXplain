"""External DeepURLBench evaluation with deterministic URL sampling and domain isolation."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import numpy as np
import pandas as pd
import pyarrow.parquet as pq
import tldextract

from .evaluate import _positive_phishing_probability, _registered_domain, _research_metrics
from .features import FEATURE_NAMES, extract_features, normalize_url
from .train import build_models, load_dataset

DEEPURLBENCH_REVISION = "945f24e377db6a605e6a43a18e479451d9c1e61d"
TARGET_LABELS = ("benign", "phishing")


def _canonical_url(url: str) -> str:
    try:
        parts = urlsplit(normalize_url(url))
        host = (parts.hostname or "").lower().rstrip(".").removeprefix("www.")
        port = parts.port
        netloc = host + (f":{port}" if port and port not in (80, 443) else "")
        return urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", parts.query, parts.fragment))
    except ValueError:
        return str(url).strip().lower()


def _stratified_url_sample(parquet_path: str | Path, sample_per_class: int, seed: int):
    """Select a deterministic uniform row sample per label using random priorities."""
    if sample_per_class < 1:
        raise ValueError("sample_per_class must be positive")
    rng = np.random.default_rng(seed)
    state = {label: {"priorities": np.empty(0), "urls": [], "dates": []} for label in TARGET_LABELS}
    parquet = pq.ParquetFile(parquet_path)
    total_rows = 0
    for batch in parquet.iter_batches(columns=["url", "label", "first_seen"], batch_size=250_000):
        total_rows += batch.num_rows
        urls = batch.column("url").to_pylist()
        labels = np.asarray(batch.column("label").to_pylist(), dtype=object)
        dates = batch.column("first_seen").to_pylist()
        priorities = rng.random(batch.num_rows)
        for label, current in state.items():
            positions = np.flatnonzero(labels == label)
            if not len(positions):
                continue
            local_count = min(sample_per_class, len(positions))
            local = positions[np.argpartition(priorities[positions], local_count - 1)[:local_count]]
            merged_priorities = np.concatenate((current["priorities"], priorities[local]))
            merged_urls = current["urls"] + [urls[index] for index in local]
            merged_dates = current["dates"] + [dates[index] for index in local]
            keep_count = min(sample_per_class, len(merged_priorities))
            keep = np.argpartition(merged_priorities, keep_count - 1)[:keep_count]
            current["priorities"] = merged_priorities[keep]
            current["urls"] = [merged_urls[index] for index in keep]
            current["dates"] = [merged_dates[index] for index in keep]
    for values in state.values():
        values.pop("priorities")
    return state, total_rows


def _build_domain_disjoint_test(sampled, train_urls, train_domains, extractor):
    test_rows = []
    audit = {
        "by_label": {
            label: {"sampled_rows": len(sampled[label]["urls"]), "exact_url_overlap_rows": 0, "training_domain_overlap_rows": 0, "duplicate_external_urls": 0}
            for label in TARGET_LABELS
        },
        "domains_with_both_labels_removed": 0,
    }
    for label in TARGET_LABELS:
        seen_urls = set()
        seen_domains = set()
        for url, first_seen in zip(sampled[label]["urls"], sampled[label]["dates"]):
            canonical = _canonical_url(url)
            domain = _registered_domain(url, extractor)
            if canonical in train_urls:
                audit["by_label"][label]["exact_url_overlap_rows"] += 1
                continue
            if domain in train_domains:
                audit["by_label"][label]["training_domain_overlap_rows"] += 1
                continue
            if canonical in seen_urls:
                audit["by_label"][label]["duplicate_external_urls"] += 1
                continue
            if domain in seen_domains:
                continue
            seen_urls.add(canonical)
            seen_domains.add(domain)
            test_rows.append({"url": url, "label": label, "first_seen": first_seen, "registered_domain": domain})
    frame = pd.DataFrame(test_rows)
    if frame.empty:
        raise ValueError("No domain-disjoint external URLs remain after overlap filtering")
    conflicting_domains = set(
        frame.groupby("registered_domain")["label"].nunique().loc[lambda counts: counts > 1].index
    )
    audit["domains_with_both_labels_removed"] = len(conflicting_domains)
    if conflicting_domains:
        frame = frame[~frame["registered_domain"].isin(conflicting_domains)].copy()
    counts = frame["label"].value_counts().to_dict()
    if any(counts.get(label, 0) < 100 for label in TARGET_LABELS):
        raise ValueError(f"Need at least 100 unseen registered domains per class; obtained {counts}")
    return frame.reset_index(drop=True), audit


def _domain_bootstrap_f1(actual, probabilities, domains, repetitions=2000, seed=2026):
    domain_codes, domain_names = pd.factorize(np.asarray(domains), sort=True)
    n_domains = len(domain_names)
    predictions = (probabilities >= .5).astype(int)
    per_domain = np.column_stack([
        np.bincount(domain_codes, weights=(actual == 1) & (predictions == 1), minlength=n_domains),
        np.bincount(domain_codes, weights=(actual == 0) & (predictions == 1), minlength=n_domains),
        np.bincount(domain_codes, weights=(actual == 1) & (predictions == 0), minlength=n_domains),
    ])
    rng = np.random.default_rng(seed)
    scores = np.empty(repetitions, dtype=float)
    for iteration in range(repetitions):
        multiplicities = np.bincount(rng.integers(0, n_domains, size=n_domains), minlength=n_domains)
        tp, fp, fn = multiplicities @ per_domain
        denominator = 2 * tp + fp + fn
        scores[iteration] = 2 * tp / denominator if denominator else 0.0
    return [float(value) for value in np.percentile(scores, [2.5, 97.5])]


def _sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def evaluate_deepurlbench(
    phiusiil_path: str | Path,
    deepurlbench_path: str | Path,
    output: str | Path,
    sample_per_class: int = 5000,
    sampling_seed: int = 42026,
    bootstrap_repetitions: int = 2000,
):
    if bootstrap_repetitions < 100:
        raise ValueError("Use at least 100 domain-bootstrap repetitions")
    X_train, y_train, source_mode = load_dataset(phiusiil_path)
    phi_urls = pd.read_csv(phiusiil_path, usecols=["URL"], low_memory=False)["URL"].fillna("").astype(str)
    extractor = tldextract.TLDExtract(suffix_list_urls=())
    train_urls = {_canonical_url(url) for url in phi_urls}
    train_domains = {_registered_domain(url, extractor) for url in phi_urls}

    sampled, dataset_rows = _stratified_url_sample(deepurlbench_path, sample_per_class, sampling_seed)
    test, sampling_audit = _build_domain_disjoint_test(sampled, train_urls, train_domains, extractor)
    X_test = pd.DataFrame(
        [extract_features(url) for url in test["url"]],
        columns=FEATURE_NAMES,
        index=test.index,
    ).astype(float)
    actual = test["label"].eq("phishing").astype(int).to_numpy()

    model_reports = {}
    for name, model in build_models().items():
        model.fit(X_train, y_train)
        probabilities = _positive_phishing_probability(model, X_test)
        metrics = _research_metrics(actual, probabilities)
        model_reports[name] = {
            **metrics,
            "predicted_phishing_fraction_at_threshold": float(np.mean(probabilities >= .5)),
            "mean_phishing_probability_by_actual_label": {
                "phishing": float(np.mean(probabilities[actual == 1])),
                "benign": float(np.mean(probabilities[actual == 0])),
            },
            "f1_domain_bootstrap_ci95": _domain_bootstrap_f1(
                actual, probabilities, test["registered_domain"].to_numpy(),
                repetitions=bootstrap_repetitions,
            ),
        }

    counts = test["label"].value_counts().to_dict()
    always_phishing_baseline = _research_metrics(actual, np.ones(len(actual), dtype=float))
    always_benign_baseline = _research_metrics(actual, np.zeros(len(actual), dtype=float))
    result = {
        "experiment": "external_domain_disjoint_evaluation_on_deepurlbench",
        "deepurlbench_source": "https://huggingface.co/datasets/DeepInstinct/DeepURLBench",
        "deepurlbench_revision": DEEPURLBENCH_REVISION,
        "deepurlbench_file": Path(deepurlbench_path).name,
        "deepurlbench_file_sha256": _sha256_file(deepurlbench_path),
        "phiusiil_file": Path(phiusiil_path).name,
        "phiusiil_file_sha256": _sha256_file(phiusiil_path),
        "phiusiil_source_mode": source_mode,
        "phiusiil_training_rows": int(len(X_train)),
        "deepurlbench_rows_scanned": int(dataset_rows),
        "deepurlbench_labels_used": {"benign": 0, "phishing": 1},
        "deepurlbench_malware_rows_excluded": True,
        "feature_count": len(FEATURE_NAMES),
        "sampling": {
            "strategy": "deterministic, label-stratified uniform row sample by seeded random priorities; remove exact canonical URL and training eTLD+1 overlap; retain one URL per unseen eTLD+1; remove eTLD+1 groups carrying both labels",
            "sample_per_class_before_filtering": sample_per_class,
            "seed": sampling_seed,
            "sampled_rows": {label: int(sampling_audit["by_label"][label]["sampled_rows"]) for label in TARGET_LABELS},
            "overlap_audit": sampling_audit,
            "test_rows_by_label": {label: int(counts.get(label, 0)) for label in TARGET_LABELS},
            "test_registered_domains": int(test["registered_domain"].nunique()),
            "first_seen_min": str(test["first_seen"].min()),
            "first_seen_max": str(test["first_seen"].max()),
        },
        "threshold": 0.5,
        "class_prevalence": {
            "phishing_fraction": float(np.mean(actual)),
            "benign_fraction": float(1 - np.mean(actual)),
        },
        "baselines": {
            "always_phishing": always_phishing_baseline,
            "always_benign": always_benign_baseline,
        },
        "bootstrap": {
            "unit": "registered domain (eTLD+1); one test URL per domain",
            "repetitions": bootstrap_repetitions,
            "seed": 2026,
            "confidence_level": 0.95,
            "note": "Intervals condition on the deterministic external sample and models trained on all PhiUSIIL rows; they do not capture dataset-source or model-training uncertainty.",
        },
        "models": model_reports,
    }
    destination = Path(output)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(result, indent=2))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--phiusiil", required=True)
    parser.add_argument("--deepurlbench", required=True)
    parser.add_argument("--output", default="/app/artifacts/deepurlbench_external_evaluation.json")
    parser.add_argument("--sample-per-class", type=int, default=5000)
    parser.add_argument("--sampling-seed", type=int, default=42026)
    parser.add_argument("--bootstrap-repetitions", type=int, default=2000)
    args = parser.parse_args()
    report = evaluate_deepurlbench(
        args.phiusiil,
        args.deepurlbench,
        args.output,
        args.sample_per_class,
        args.sampling_seed,
        args.bootstrap_repetitions,
    )
    print(json.dumps(report, indent=2))
