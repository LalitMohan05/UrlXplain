# External dataset audit: URL-Phish

## Source, version, and safe handling

- Dataset: [URL-Phish: A Feature-Engineered Dataset for Phishing Detection](https://data.mendeley.com/datasets/65z9twcx3r/2), Mendeley Data version 2, DOI `10.17632/65z9twcx3r.2`.
- Dataset article: Dam Minh and Tran Cong, “A feature-engineered dataset of benign and phishing URLs for machine learning and large language models evaluation,” *Data in Brief* 63 (2025), 112162, [doi:10.1016/j.dib.2025.112162](https://doi.org/10.1016/j.dib.2025.112162). The article describes the initial version; cite the version-2 dataset record for the file evaluated here.
- The Mendeley record lists CC BY 4.0. Attribute the dataset and article; confirm the reuse terms for the upstream ROR and PhishTank material and the intended publication venue. This is not legal advice.
- Local file: `data/external/URL-Phish-v2/Dataset.csv` (Git-ignored; not redistributed).
- SHA-256: `d68b3cd0648dcf9c775347416ad1a8995e8a025921fbe3871ca6158d4db3c3a1` (matches the public Mendeley file metadata).
- The CSV was treated as untrusted data. Its URLs were parsed offline only; no URL was opened, resolved, or contacted.

The dataset record says the benign URLs were obtained from Research Organization Registry (ROR) data and the phishing URLs from PhishTank, collected between November 2024 and September 2025. The record maps `0 = benign`, `1 = phishing`. The associated article reports source and cleaning procedures, but the CSV contains no per-URL source-verification evidence or collection timestamp. We therefore treat these as source-assigned labels, not independently verified ground truth. “Benign” in particular means included from the authors' trusted-source collection, not a guarantee of harmlessness.

## Local file and overlap audit

The downloaded version-2 file contains 116,600 rows and 26 columns. The raw URL and label columns were used; all precomputed feature columns were ignored. There are 100,000 benign and 16,600 phishing-labeled rows, with no missing URL or label values. The audit found 1,369 repeated raw-URL rows and 1,589 repeated URLs after the evaluator's canonicalization. No canonical URL had conflicting labels, and no URL was missing a host.

Overlap was checked against all 235,795 PhiUSIIL training rows using the same URL canonicalization and offline `tldextract` Public Suffix List used by the DeepURLBench experiment:

| Audit item | Benign | Phishing | Total |
|---|---:|---:|---:|
| Canonical URL matches to PhiUSIIL | 2,664 | 1 | 2,665 |
| Rows on a PhiUSIIL eTLD+1 domain | 13,061 | 10,123 | 23,184 |
| Unique canonical URLs on unseen domains after deduplication | 85,807 | 6,412 | 92,219 |
| Eligible eTLD+1 domains containing this label | 79,548 | 4,117 | 83,659 overall |

The training-domain row count includes the exact canonical URL matches; do not add the first two rows. Six eligible eTLD+1 domains have URLs carrying both labels before one URL is sampled. These counts show that a useful number of both classes remain after strict training-domain exclusion, but the phishing source and label evidence are not fully independent of all possible PhiUSIIL source feeds.

## External-test construction

`ml-service/app/evaluate_url_phish.py` refits the same three fixed classifiers on all PhiUSIIL rows, using only the raw URL column and the same 25 deterministic lexical/structural URL features. It drops missing rows, removes conflicting canonical URLs if present, deduplicates canonical URLs, and excludes every eTLD+1 in PhiUSIIL. It samples 10,000 of the 83,659 eligible eTLD+1 domains uniformly without replacement using seed `42028`; within each selected domain it chooses one URL uniformly from its eligible canonical URLs. The threshold remains fixed at `0.5`; no URL-Phish labels were used for training or threshold selection.

The final sample has 9,506 benign and 494 phishing-labeled URLs (4.94% positive). This is a sample-specific label proportion, not an estimate of real-world traffic prevalence. Because this CSV has no per-row timestamps, this is an unseen-domain external-source test, **not** a temporal test. The 2024–2025 source collection period reported by the article cannot be assigned to individual CSV records.

## Results

The machine-readable output is [`results/url_phish_external_evaluation.json`](results/url_phish_external_evaluation.json). F1 intervals are 2,000-replicate 95% percentile bootstraps over sampled domains. The paired F1-difference interval resamples the same domains for the model and always-phishing baseline; both interval types condition on this sample and the fitted models.

| Model | Precision | Recall | F1 (95% domain-bootstrap CI) | F1 difference vs. always-phishing (95% paired CI) | ROC-AUC | Predicted phishing fraction |
|---|---:|---:|---:|---:|---:|---:|
| Logistic Regression | 0.0584 | 0.8603 | 0.1093 [0.0995, 0.1194] | +0.0152 [+0.0113, +0.0193] | 0.6828 | 72.82% |
| Random Forest | 0.0582 | 0.8603 | 0.1090 [0.0992, 0.1191] | +0.0149 [+0.0111, +0.0189] | 0.7030 | 73.02% |
| XGBoost | 0.0583 | 0.8603 | 0.1092 [0.0993, 0.1192] | +0.0150 [+0.0112, +0.0190] | 0.5948 | 72.92% |
| Always predict phishing | 0.0494 | 1.0000 | 0.0941 | — | 0.5000 | 100.00% |

On this sample, the models' F1 values exceed the always-phishing baseline by about 0.015, and the paired conditional bootstrap intervals for the differences are above zero. However, precision is only about 5.8%, and the models label roughly 73% of URLs as phishing despite a 4.94% sample label rate. The result indicates some ranking signal (ROC-AUC 0.595–0.703) but poor fixed-threshold classification utility and a high false-positive burden. It does not establish deployment performance or robust generalization beyond the two audited sources.

## Limitations and interpretation

- URL-Phish and PhiUSIIL are separate published datasets, but their complete upstream feed provenance is not demonstrably disjoint. Removing all shared eTLD+1 domains prevents direct domain overlap in this test; it cannot prove that source processes or labels are independent.
- The ROR-based benign labels and PhishTank-sourced phishing labels have different evidence and may contain errors. No URL was independently re-adjudicated in this study.
- The 4.94% sample phishing proportion results from uniform domain sampling and the dataset's eligible-domain labels, not a deployment base rate. Precision and F1 depend on prevalence.
- The bootstrap is conditional on one seeded sample and fixed models. It does not include data-source, label, or training uncertainty.
- This is not a time-based test because the downloaded CSV has no per-URL collection dates.
- The dataset record lists CC BY 4.0, but upstream source terms and the publication venue should be checked. Keep the raw dataset local and out of Git.

## Reproduction

After placing the official version-2 `Dataset.csv` at `data/external/URL-Phish-v2/Dataset.csv`:

```sh
docker compose build ml-service
docker compose run --rm --no-deps ml-service python -m app.evaluate_url_phish \
  --phiusiil /app/data/PhiUSIIL_Phishing_URL_Dataset.csv \
  --url-phish /app/data/external/URL-Phish-v2/Dataset.csv \
  --sample-size 10000 --seed 42028 --bootstrap-repetitions 2000
```

The report contains aggregate metrics and hashes, not raw URLs. The source file is local-only and ignored by Git.
