"""External DeepURLBench evaluation with deterministic URL sampling and domain isolation."""
from __future__ import annotations

import argparse
import hashlib
import heapq
import json
from functools import lru_cache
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


def _uniform_url_sample(parquet_path: str | Path, sample_size: int, seed: int):
    """Select a deterministic uniform row sample across benign and phishing URLs."""
    if sample_size < 1:
        raise ValueError("sample_size must be positive")
    rng = np.random.default_rng(seed)
    current = {"priorities": np.empty(0), "urls": [], "labels": [], "dates": []}
    parquet = pq.ParquetFile(parquet_path)
    total_rows = 0
    for batch in parquet.iter_batches(columns=["url", "label", "first_seen"], batch_size=250_000):
        total_rows += batch.num_rows
        urls = batch.column("url").to_pylist()
        labels = np.asarray(batch.column("label").to_pylist(), dtype=object)
        dates = batch.column("first_seen").to_pylist()
        positions = np.flatnonzero(np.isin(labels, TARGET_LABELS))
        if not len(positions):
            continue
        priorities = rng.random(batch.num_rows)
        local_count = min(sample_size, len(positions))
        local = positions[np.argpartition(priorities[positions], local_count - 1)[:local_count]]
        merged_priorities = np.concatenate((current["priorities"], priorities[local]))
        merged_urls = current["urls"] + [urls[index] for index in local]
        merged_labels = current["labels"] + [labels[index] for index in local]
        merged_dates = current["dates"] + [dates[index] for index in local]
        keep_count = min(sample_size, len(merged_priorities))
        keep = np.argpartition(merged_priorities, keep_count - 1)[:keep_count]
        current = {
            "priorities": merged_priorities[keep],
            "urls": [merged_urls[index] for index in keep],
            "labels": [merged_labels[index] for index in keep],
            "dates": [merged_dates[index] for index in keep],
        }
    current.pop("priorities")
    return current, total_rows


@lru_cache(maxsize=250_000)
def _domain_priority(domain: str, seed: int) -> int:
    key = int(seed).to_bytes(8, "big", signed=False)
    digest = hashlib.blake2b(domain.encode("utf-8"), key=key, digest_size=8).digest()
    return int.from_bytes(digest, "big")


def _uniform_domain_sample(
    parquet_path: str | Path,
    sample_size: int,
    seed: int,
    train_urls,
    train_domains,
    extractor,
):
    """Select domains uniformly from all eligible domains, then one URL per domain."""
    if sample_size < 1:
        raise ValueError("sample_size must be positive")
    if seed < 0 or seed >= 2**64:
        raise ValueError("seed must be between 0 and 2**64 - 1")
    rng = np.random.default_rng(seed)
    selected = {}
    priorities = []
    audit = {
        "rows_scanned": 0,
        "by_label": {
            label: {"training_url_overlaps": 0, "training_domain_overlaps": 0}
            for label in TARGET_LABELS
        },
    }
    parquet = pq.ParquetFile(parquet_path)
    for batch in parquet.iter_batches(columns=["url", "label", "first_seen"], batch_size=250_000):
        audit["rows_scanned"] += batch.num_rows
        urls = batch.column("url").to_pylist()
        labels = np.asarray(batch.column("label").to_pylist(), dtype=object)
        dates = batch.column("first_seen").to_pylist()
        row_priorities = rng.random(batch.num_rows)
        for index in np.flatnonzero(np.isin(labels, TARGET_LABELS)):
            url = str(urls[index] or "")
            label = str(labels[index])
            domain = _registered_domain(url, extractor)
            if domain in train_domains:
                if _canonical_url(url) in train_urls:
                    audit["by_label"][label]["training_url_overlaps"] += 1
                else:
                    audit["by_label"][label]["training_domain_overlaps"] += 1
                continue
            if domain == "<missing-host>":
                continue
            domain_priority = _domain_priority(domain, seed)
            candidate = {
                "url": url,
                "label": label,
                "first_seen": dates[index],
                "registered_domain": domain,
                "row_priority": row_priorities[index],
            }
            current = selected.get(domain)
            if current is not None:
                if candidate["row_priority"] < current["row_priority"]:
                    selected[domain] = {**candidate, "domain_priority": domain_priority}
                continue
            if len(selected) < sample_size:
                selected[domain] = {**candidate, "domain_priority": domain_priority}
                heapq.heappush(priorities, (-domain_priority, domain))
                continue
            largest_priority, largest_domain = -priorities[0][0], priorities[0][1]
            if (domain_priority, domain) < (largest_priority, largest_domain):
                heapq.heappop(priorities)
                del selected[largest_domain]
                selected[domain] = {**candidate, "domain_priority": domain_priority}
                heapq.heappush(priorities, (-domain_priority, domain))
    rows = [
        {key: value for key, value in selected[domain].items() if key not in ("row_priority", "domain_priority")}
        for domain in sorted(selected)
    ]
    frame = pd.DataFrame(rows)
    if frame.empty:
        raise ValueError("No unseen registered domains remain after overlap filtering")
    counts = frame["label"].value_counts().to_dict()
    if any(counts.get(label, 0) < 100 for label in TARGET_LABELS):
        raise ValueError(f"Need at least 100 unseen registered domains per class; obtained {counts}")
    audit["sampled_domains_by_label"] = {label: int(counts.get(label, 0)) for label in TARGET_LABELS}
    audit["sampled_registered_domains"] = int(len(frame))
    return frame.reset_index(drop=True), audit


def _build_domain_disjoint_test(sampled, train_urls, train_domains, extractor):
    audit = {
        "sampled_rows_by_label": {
            label: int(np.count_nonzero(np.asarray(sampled["labels"]) == label))
            for label in TARGET_LABELS
        },
        "by_label": {
            label: {"sampled_rows": 0, "exact_url_overlap_rows": 0, "training_domain_overlap_rows": 0, "duplicate_external_urls": 0}
            for label in TARGET_LABELS
        },
        "canonical_urls_with_both_labels_removed": 0,
        "domains_with_both_labels_retained": 0,
        "missing_host_rows_removed": 0,
    }
    test_rows = {}
    conflicting_urls = set()
    for url, label, first_seen in zip(sampled["urls"], sampled["labels"], sampled["dates"]):
        audit["by_label"][label]["sampled_rows"] += 1
        canonical = _canonical_url(url)
        domain = _registered_domain(url, extractor)
        if canonical in train_urls:
            audit["by_label"][label]["exact_url_overlap_rows"] += 1
            continue
        if domain in train_domains:
            audit["by_label"][label]["training_domain_overlap_rows"] += 1
            continue
        if domain == "<missing-host>":
            audit["missing_host_rows_removed"] += 1
            continue
        if canonical in test_rows:
            audit["by_label"][label]["duplicate_external_urls"] += 1
            if test_rows[canonical]["label"] != label:
                conflicting_urls.add(canonical)
            continue
        test_rows[canonical] = {
            "url": url,
            "label": label,
            "first_seen": first_seen,
            "registered_domain": domain,
        }
    audit["canonical_urls_with_both_labels_removed"] = len(conflicting_urls)
    frame = pd.DataFrame([row for canonical, row in test_rows.items() if canonical not in conflicting_urls])
    if frame.empty:
        raise ValueError("No domain-disjoint external URLs remain after overlap filtering")
    domains_with_both_labels = frame.groupby("registered_domain")["label"].nunique().gt(1)
    audit["domains_with_both_labels_retained"] = int(domains_with_both_labels.sum())
    counts = frame["label"].value_counts().to_dict()
    if any(counts.get(label, 0) < 100 for label in TARGET_LABELS):
        raise ValueError(f"Need at least 100 unseen-domain URLs per class; obtained {counts}")
    return frame.reset_index(drop=True), audit


def _one_url_per_domain_indices(domains, seed=2027):
    domains = np.asarray(domains)
    grouped_indices = pd.Series(np.arange(len(domains))).groupby(domains, sort=True).indices
    rng = np.random.default_rng(seed)
    return np.asarray([rng.choice(indices) for indices in grouped_indices.values()], dtype=int)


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
    sample_size: int = 10000,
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

    sampled, dataset_rows = _uniform_url_sample(deepurlbench_path, sample_size, sampling_seed)
    test, sampling_audit = _build_domain_disjoint_test(sampled, train_urls, train_domains, extractor)
    domain_sampling_seed = sampling_seed + 1
    domain_test, domain_sampling_audit = _uniform_domain_sample(
        deepurlbench_path, sample_size, domain_sampling_seed, train_urls, train_domains, extractor,
    )
    X_test = pd.DataFrame(
        [extract_features(url) for url in test["url"]],
        columns=FEATURE_NAMES,
        index=test.index,
    ).astype(float)
    X_domain_test = pd.DataFrame(
        [extract_features(url) for url in domain_test["url"]],
        columns=FEATURE_NAMES,
        index=domain_test.index,
    ).astype(float)
    actual = test["label"].eq("phishing").astype(int).to_numpy()
    domain_actual = domain_test["label"].eq("phishing").astype(int).to_numpy()
    domain_names = domain_test["registered_domain"].to_numpy()

    domains = test["registered_domain"].to_numpy()
    domain_cluster_sizes = test.groupby("registered_domain").size()
    one_per_domain_indices = _one_url_per_domain_indices(domains)
    largest_domain = domain_cluster_sizes.idxmax()
    without_largest_domain_indices = np.flatnonzero(domains != largest_domain)
    sensitivity_indices = {
        "one_url_per_domain": one_per_domain_indices,
        "without_largest_domain": without_largest_domain_indices,
    }
    domain_sensitivity = {}
    for sensitivity_name, indices in sensitivity_indices.items():
        sensitivity_actual = actual[indices]
        sensitivity_domains = domains[indices]
        sensitivity_counts = test.iloc[indices]["label"].value_counts().to_dict()
        domain_sensitivity[sensitivity_name] = {
            "test_rows": int(len(indices)),
            "test_registered_domains": int(pd.Series(sensitivity_domains).nunique()),
            "test_rows_by_label": {label: int(sensitivity_counts.get(label, 0)) for label in TARGET_LABELS},
            "always_phishing_baseline": _research_metrics(
                sensitivity_actual, np.ones(len(indices), dtype=float),
            ),
        }

    model_reports = {}
    uniform_domain_model_reports = {}
    for name, model in build_models().items():
        model.fit(X_train, y_train)
        probabilities = _positive_phishing_probability(model, X_test)
        domain_probabilities = _positive_phishing_probability(model, X_domain_test)
        domain_metrics = _research_metrics(domain_actual, domain_probabilities)
        uniform_domain_model_reports[name] = {
            **domain_metrics,
            "predicted_phishing_fraction_at_threshold": float(np.mean(domain_probabilities >= .5)),
            "f1_domain_bootstrap_ci95": _domain_bootstrap_f1(
                domain_actual, domain_probabilities, domain_names,
                repetitions=bootstrap_repetitions,
            ),
        }
        metrics = _research_metrics(actual, probabilities)
        model_sensitivities = {}
        for sensitivity_name, indices in sensitivity_indices.items():
            sensitivity_actual = actual[indices]
            sensitivity_probabilities = probabilities[indices]
            sensitivity_domains = domains[indices]
            model_sensitivities[sensitivity_name] = {
                **_research_metrics(sensitivity_actual, sensitivity_probabilities),
                "f1_domain_bootstrap_ci95": _domain_bootstrap_f1(
                    sensitivity_actual, sensitivity_probabilities, sensitivity_domains,
                    repetitions=bootstrap_repetitions,
                ),
            }
        model_reports[name] = {
            **metrics,
            "predicted_phishing_fraction_at_threshold": float(np.mean(probabilities >= .5)),
            "mean_phishing_probability_by_actual_label": {
                "phishing": float(np.mean(probabilities[actual == 1])),
                "benign": float(np.mean(probabilities[actual == 0])),
            },
            "f1_domain_bootstrap_ci95": _domain_bootstrap_f1(
                actual, probabilities, domains,
                repetitions=bootstrap_repetitions,
            ),
            "domain_sensitivity": model_sensitivities,
        }

    counts = test["label"].value_counts().to_dict()
    domain_cluster_sizes = test.groupby("registered_domain").size()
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
        "deepurlbench_rows_scanned_for_uniform_domain_sample": int(domain_sampling_audit["rows_scanned"]),
        "deepurlbench_labels_used": {"benign": 0, "phishing": 1},
        "deepurlbench_malware_rows_excluded": True,
        "feature_count": len(FEATURE_NAMES),
        "sampling": {
            "strategy": "deterministic uniform row sample across benign and phishing labels by seeded random priorities; remove exact canonical URL and training eTLD+1 overlap; deduplicate canonical URLs; retain all sampled URLs from unseen domains, including domains with mixed URL labels",
            "sample_size_before_filtering": sample_size,
            "seed": sampling_seed,
            "sampled_rows_by_label": sampling_audit["sampled_rows_by_label"],
            "overlap_audit": sampling_audit,
            "test_rows_by_label": {label: int(counts.get(label, 0)) for label in TARGET_LABELS},
            "test_rows": int(len(test)),
            "test_unique_canonical_urls": int(test["url"].map(_canonical_url).nunique()),
            "test_registered_domains": int(test["registered_domain"].nunique()),
            "urls_per_registered_domain": {
                "median": float(domain_cluster_sizes.median()),
                "p95": float(domain_cluster_sizes.quantile(0.95)),
                "max": int(domain_cluster_sizes.max()),
            },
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
        "domain_sensitivity": {
            "one_url_per_domain_selection_seed": 2027,
            "largest_domain_urls_removed": int(domain_cluster_sizes.max()),
            "largest_domain_excluded_rows": int(len(without_largest_domain_indices)),
            "results": domain_sensitivity,
        },
        "uniform_domain_sample": {
            "sampling": {
                "strategy": "bottom-k keyed-hash sample of unique eligible eTLD+1 domains across the full corpus; select one seeded-random URL row within each selected domain",
                "sample_size": sample_size,
                "seed": domain_sampling_seed,
                "audit": domain_sampling_audit,
                "test_registered_domains": int(domain_test["registered_domain"].nunique()),
                "test_rows_by_label": {
                    label: int(domain_test["label"].value_counts().get(label, 0))
                    for label in TARGET_LABELS
                },
                "first_seen_min": str(domain_test["first_seen"].min()),
                "first_seen_max": str(domain_test["first_seen"].max()),
            },
            "threshold": 0.5,
            "class_prevalence": {
                "phishing_fraction": float(np.mean(domain_actual)),
                "benign_fraction": float(1 - np.mean(domain_actual)),
            },
            "always_phishing_baseline": _research_metrics(
                domain_actual, np.ones(len(domain_actual), dtype=float),
            ),
            "models": uniform_domain_model_reports,
        },
        "bootstrap": {
            "unit": "registered domain (eTLD+1); all sampled URL rows for a selected domain are resampled together",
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
    parser.add_argument("--sample-size", type=int, default=10000)
    parser.add_argument("--sampling-seed", type=int, default=42026)
    parser.add_argument("--bootstrap-repetitions", type=int, default=2000)
    args = parser.parse_args()
    report = evaluate_deepurlbench(
        args.phiusiil,
        args.deepurlbench,
        args.output,
        args.sample_size,
        args.sampling_seed,
        args.bootstrap_repetitions,
    )
    print(json.dumps(report, indent=2))
