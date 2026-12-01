"""Evaluate fixed PhiUSIIL URL models on unseen domains from URL-Phish."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd
import tldextract

from .evaluate import _positive_phishing_probability, _registered_domain, _research_metrics
from .evaluate_external import _canonical_url, _domain_bootstrap_f1
from .features import FEATURE_NAMES, extract_features
from .train import build_models, load_dataset

URL_PHISH_DOI = "10.17632/65z9twcx3r.2"
URL_PHISH_SOURCE = "https://data.mendeley.com/datasets/65z9twcx3r/2"


def _sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _domain_bootstrap_f1_difference(actual, probabilities, repetitions=2000, seed=2026):
    actual = np.asarray(actual, dtype=int)
    predictions = np.asarray(probabilities) >= 0.5
    n = len(actual)
    if n == 0:
        raise ValueError("Cannot bootstrap an empty sample")
    model_counts = np.column_stack([
        (actual == 1) & predictions,
        (actual == 0) & predictions,
        (actual == 1) & ~predictions,
    ]).astype(int)
    baseline_counts = np.column_stack([
        actual == 1,
        actual == 0,
        np.zeros(n, dtype=bool),
    ]).astype(int)
    rng = np.random.default_rng(seed)
    differences = np.empty(repetitions, dtype=float)
    for iteration in range(repetitions):
        multiplicities = np.bincount(rng.integers(0, n, size=n), minlength=n)
        model_tp, model_fp, model_fn = multiplicities @ model_counts
        baseline_tp, baseline_fp, baseline_fn = multiplicities @ baseline_counts
        model_denominator = 2 * model_tp + model_fp + model_fn
        baseline_denominator = 2 * baseline_tp + baseline_fp + baseline_fn
        model_f1 = 2 * model_tp / model_denominator if model_denominator else 0.0
        baseline_f1 = 2 * baseline_tp / baseline_denominator if baseline_denominator else 0.0
        differences[iteration] = model_f1 - baseline_f1
    return [float(value) for value in np.percentile(differences, [2.5, 97.5])]


def _sample_unseen_domains(
    frame: pd.DataFrame,
    train_urls: set[str],
    train_domains: set[str],
    extractor,
    sample_size: int,
    seed: int,
):
    """Sample domains uniformly, then one URL uniformly within each selected domain."""
    if sample_size < 1:
        raise ValueError("sample_size must be positive")
    if seed < 0:
        raise ValueError("seed must be non-negative")

    frame = frame[["url", "label"]].dropna(subset=["url", "label"]).copy()
    frame["url"] = frame["url"].astype(str)
    frame["label"] = frame["label"].astype(int)
    if not set(frame["label"].unique()) <= {0, 1}:
        raise ValueError("URL-Phish labels must be 0 (benign) or 1 (phishing)")
    frame["canonical_url"] = frame["url"].map(_canonical_url)
    frame["registered_domain"] = frame["url"].map(lambda url: _registered_domain(url, extractor))

    audit = {
        "input_rows": int(len(frame)),
        "input_rows_by_label": {str(label): int(count) for label, count in frame["label"].value_counts().sort_index().items()},
        "exact_canonical_url_overlap_rows": int(frame["canonical_url"].isin(train_urls).sum()),
        "exact_canonical_url_overlap_rows_by_label": {
            str(label): int(count)
            for label, count in frame[frame["canonical_url"].isin(train_urls)]["label"].value_counts().sort_index().items()
        },
        "training_domain_overlap_rows": int(frame["registered_domain"].isin(train_domains).sum()),
        "training_domain_overlap_rows_by_label": {
            str(label): int(count)
            for label, count in frame[frame["registered_domain"].isin(train_domains)]["label"].value_counts().sort_index().items()
        },
        "missing_host_rows": int(frame["registered_domain"].eq("<missing-host>").sum()),
        "duplicate_canonical_rows_removed": 0,
        "conflicting_canonical_urls_removed": 0,
    }

    frame = frame[frame["registered_domain"] != "<missing-host>"]
    conflicting = frame.groupby("canonical_url")["label"].nunique()
    conflicting_urls = set(conflicting[conflicting > 1].index)
    audit["conflicting_canonical_urls_removed"] = int(len(conflicting_urls))
    frame = frame[~frame["canonical_url"].isin(conflicting_urls)]
    before_deduplicate = len(frame)
    frame = frame.drop_duplicates("canonical_url", keep="first")
    audit["duplicate_canonical_rows_removed"] = int(before_deduplicate - len(frame))
    frame = frame[~frame["canonical_url"].isin(train_urls)]
    frame = frame[~frame["registered_domain"].isin(train_domains)]

    groups = {
        domain: group.sort_values("canonical_url").reset_index(drop=True)
        for domain, group in frame.groupby("registered_domain", sort=True)
    }
    if not groups:
        raise ValueError("No eligible unseen registered domains remain")
    audit["eligible_unique_domains_with_label"] = {
        "benign": int(frame.loc[frame["label"].eq(0), "registered_domain"].nunique()),
        "phishing": int(frame.loc[frame["label"].eq(1), "registered_domain"].nunique()),
    }
    domains = np.asarray(list(groups), dtype=object)
    rng = np.random.default_rng(seed)
    selected_domains = rng.choice(domains, size=min(sample_size, len(domains)), replace=False)
    selected_rows = [groups[domain].iloc[int(rng.integers(len(groups[domain])))] for domain in selected_domains]
    sample = pd.DataFrame(selected_rows).reset_index(drop=True)

    class_counts = sample["label"].value_counts().to_dict()
    if any(class_counts.get(label, 0) < 100 for label in (0, 1)):
        raise ValueError(
            "Need at least 100 sampled domains for each class; "
            f"obtained benign={class_counts.get(0, 0)}, phishing={class_counts.get(1, 0)}"
        )
    audit.update({
        "eligible_unique_domains": int(len(domains)),
        "eligible_unique_urls": int(len(frame)),
        "selected_domains": int(len(sample)),
        "selected_rows_by_label": {
            "benign": int(class_counts.get(0, 0)),
            "phishing": int(class_counts.get(1, 0)),
        },
        "selected_mixed_label_domains_before_url_selection": int(
            frame.groupby("registered_domain")["label"].nunique().gt(1).sum()
        ),
    })
    return sample, audit


def evaluate_url_phish(
    phiusiil_path: str | Path,
    url_phish_path: str | Path,
    output: str | Path,
    sample_size: int = 10000,
    seed: int = 42028,
    bootstrap_repetitions: int = 2000,
):
    if bootstrap_repetitions < 100:
        raise ValueError("Use at least 100 domain-bootstrap repetitions")

    X_train, y_train, source_mode = load_dataset(phiusiil_path)
    phi_urls = pd.read_csv(phiusiil_path, usecols=["URL"], low_memory=False)["URL"].fillna("").astype(str)
    extractor = tldextract.TLDExtract(suffix_list_urls=())
    train_urls = {_canonical_url(url) for url in phi_urls}
    train_domains = {_registered_domain(url, extractor) for url in phi_urls}

    source = pd.read_csv(url_phish_path, usecols=["url", "label"], low_memory=False)
    sample, sampling_audit = _sample_unseen_domains(
        source, train_urls, train_domains, extractor, sample_size, seed,
    )
    X_test = pd.DataFrame(
        [extract_features(url) for url in sample["url"]],
        columns=FEATURE_NAMES,
    ).astype(float)
    actual = sample["label"].eq(1).astype(int).to_numpy()
    domains = sample["registered_domain"].to_numpy()
    baseline = _research_metrics(actual, np.ones(len(actual), dtype=float))
    models = {}
    for name, model in build_models().items():
        model.fit(X_train, y_train)
        probabilities = _positive_phishing_probability(model, X_test)
        metrics = _research_metrics(actual, probabilities)
        models[name] = {
            **metrics,
            "predicted_phishing_fraction_at_threshold": float(np.mean(probabilities >= 0.5)),
            "f1_domain_bootstrap_ci95": _domain_bootstrap_f1(
                actual, probabilities, domains, repetitions=bootstrap_repetitions,
            ),
            "f1_difference_vs_always_phishing": {
                "estimate": float(metrics["f1"] - baseline["f1"]),
                "domain_bootstrap_ci95": _domain_bootstrap_f1_difference(
                    actual, probabilities, repetitions=bootstrap_repetitions,
                ),
            },
        }

    result = {
        "experiment": "external_uniform_unseen_domain_evaluation_on_url_phish",
        "source": URL_PHISH_SOURCE,
        "source_doi": URL_PHISH_DOI,
        "source_license": "CC BY 4.0",
        "source_file": Path(url_phish_path).name,
        "source_file_sha256": _sha256_file(url_phish_path),
        "phiusiil_file": Path(phiusiil_path).name,
        "phiusiil_file_sha256": _sha256_file(phiusiil_path),
        "phiusiil_source_mode": source_mode,
        "phiusiil_training_rows": int(len(X_train)),
        "url_phish_rows_scanned": int(len(source)),
        "feature_count": len(FEATURE_NAMES),
        "label_mapping": {"0": "benign", "1": "phishing"},
        "sampling": {
            "strategy": "uniform sample of eligible eTLD+1 domains after excluding PhiUSIIL domains; one seeded-random URL per selected domain",
            "sample_size_requested": sample_size,
            "seed": seed,
            "threshold": 0.5,
            **sampling_audit,
        },
        "class_prevalence": {
            "phishing_fraction": float(np.mean(actual)),
            "benign_fraction": float(1 - np.mean(actual)),
        },
        "always_phishing_baseline": baseline,
        "models": models,
        "bootstrap": {
            "unit": "registered domain (eTLD+1); one URL observation per sampled domain",
            "repetitions": bootstrap_repetitions,
            "seed": 2026,
            "confidence_level": 0.95,
            "note": "Intervals condition on the sampled domains and models trained on all PhiUSIIL rows; they do not capture dataset-source, label, or model-training uncertainty.",
        },
        "date_limit": "The source CSV provides no per-URL collection timestamp; this is not a temporal test.",
    }
    destination = Path(output)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(result, indent=2))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--phiusiil", required=True)
    parser.add_argument("--url-phish", required=True)
    parser.add_argument("--output", default="/app/artifacts/url_phish_external_evaluation.json")
    parser.add_argument("--sample-size", type=int, default=10000)
    parser.add_argument("--seed", type=int, default=42028)
    parser.add_argument("--bootstrap-repetitions", type=int, default=2000)
    args = parser.parse_args()
    report = evaluate_url_phish(
        args.phiusiil, args.url_phish, args.output,
        args.sample_size, args.seed, args.bootstrap_repetitions,
    )
    print(json.dumps(report, indent=2))
