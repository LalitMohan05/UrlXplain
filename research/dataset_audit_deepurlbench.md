# External dataset audit: DeepURLBench

## Source, license, and safe handling

- Dataset: [DeepURLBench](https://huggingface.co/datasets/DeepInstinct/DeepURLBench), official Hugging Face repository revision `945f24e377db6a605e6a43a18e479451d9c1e61d`.
- Paper: Schvartzman et al., [“A New Dataset and Methodology for Malicious URL Classification”](https://arxiv.org/abs/2501.00356).
- Dataset card license: CC BY-NC 4.0. This evaluation is for non-commercial research; cite the authors/dataset and do not redistribute the raw file. Confirm publication reuse with a supervisor or librarian if the paper or venue has commercial terms; this is not legal advice.
- Downloaded file: `data/external/DeepURLBench/urls_without_dns.parquet` (ignored by Git).
- The file is Parquet data, not an executable. Hugging Face marks the data files “unsafe,” but the page does not state the scanner's reason; we therefore treated this file as untrusted data. We only read it locally, never opened, resolved, or contacted any listed URL. The downloaded file SHA-256, `f39c11f915169accf5bd8e553026cd006f7b93de7da0f914a36ee309f7f4dfce`, matches the official download endpoint's ETag.

## Label provenance (from the dataset paper)

The DeepURLBench paper says its URLs were gathered from public allow-lists and deny-lists during 2020–2023 and labels were based on VirusTotal vendor verdicts. It describes a heuristic rather than independently adjudicated ground truth: candidate harmful URLs were assessed using vendor coverage and detection rate against a high-confidence calibration set (at least nine matching non-safe detections); phishing or malware labels required unanimous non-safe verdicts from at least two selected high-quality vendors and a combined vendor-quality score above the paper's threshold. The paper describes benign URLs as those not flagged as malicious by any selected high-quality vendor. It also excludes recently first-seen URLs to allow time for reputation signals to accumulate.

These are the authors' stated labeling rules, not a verification performed by UrlXplain. In particular, a dataset label of `benign` means “not flagged under the authors' chosen vendor-and-threshold procedure,” not proof that a URL is harmless. See [`label_provenance.md`](label_provenance.md) for the comparison with PhiUSIIL and implications for interpreting external scores.

## Dataset metadata scan

The `urls_without_dns.parquet` file contains 22,192,924 records with columns `url`, `label`, and `first_seen`. A batched offline scan found:

| Label | Records |
|---|---:|
| benign | 12,673,935 |
| phishing | 6,761,477 |
| malware | 2,757,512 |

There were no missing `first_seen` timestamps in the scan. The observed date range is 2010-06-01 through 2023-03-08. The phishing study excludes the malware class. These dataset-level counts are descriptive; the evaluation below uses a reproducible sample, not all 19.4 million benign/phishing rows.

## External-test construction

The evaluator `ml-service/app/evaluate_external.py` trains the fixed Logistic Regression, Random Forest, and XGBoost configurations on all 235,795 PhiUSIIL rows. It draws a deterministic uniform row sample across the benign and phishing classes together from the full DeepURLBench Parquet file, using seed `42026` and random priorities; malware rows are excluded. This avoids deliberately imposing equal class counts. It recomputes the same 25 lexical URL features from raw URLs and does not use DNS data or precomputed DeepURLBench features.

Before scoring, the evaluator removes canonical URL matches and all eTLD+1 domains present in PhiUSIIL, then deduplicates canonical test URLs. It retains multiple distinct URLs from an unseen registered domain, including a domain with both benign- and phishing-labeled URLs. The test therefore represents sampled URL rows from domains absent from training; the bootstrap resamples registered domains and keeps their URL rows together. eTLD+1 is derived offline with `tldextract` and its bundled Public Suffix List. No network call is made for URL resolution or suffix data.

For this seeded evaluation, the resulting class balance is specific to this dataset sample and is not a live-web prevalence estimate. The per-domain sensitivity check samples from domains represented in this URL sample; it does not estimate performance over a uniform sample of all eligible DeepURLBench domains. Test `first_seen` dates are descriptive only: because PhiUSIIL has no matching per-row timestamps, this is **not** a future-only temporal test. Threshold `0.5` was fixed before external evaluation.

## Results

The paired metric output is in [`results/deepurlbench_external_evaluation.json`](results/deepurlbench_external_evaluation.json). The updated uniform URL-row sample contains 8,732 URLs from 6,526 registered domains: 5,597 benign and 3,135 phishing (35.90% phishing). Three mixed-label domains are retained, and all URL rows from a domain are resampled together for confidence intervals. The median and 95th percentile are one URL per domain, but the largest domain contributes 919 URLs (10.5% of the sample); this cluster-size skew is important when interpreting the wide intervals. F1 intervals are 2,000-resample 95% percentile domain-cluster bootstraps, conditional on this sample and the fitted models.

| Model | Precision | Recall | F1 | 95% domain-bootstrap F1 interval | ROC-AUC | Brier score |
|---|---:|---:|---:|---:|---:|---:|
| Logistic Regression | 0.3831 | 0.9649 | 0.5485 | [0.3349, 0.6926] | 0.5937 | 0.5630 |
| Random Forest | 0.3818 | 0.9614 | 0.5466 | [0.3308, 0.6917] | 0.6042 | 0.5593 |
| XGBoost | 0.3817 | 0.9595 | 0.5462 | [0.3305, 0.6913] | 0.5723 | 0.5670 |

The always-phishing baseline has F1 `0.5284` on the URL-weighted sample. The models score only modestly above that point baseline, have weak ROC-AUC (0.572–0.604), and flag about 90.2% of URLs as phishing despite the 35.9% sample prevalence. They remain far below the within-PhiUSIIL cross-validation results; this is not evidence of useful live-web accuracy.

### Domain-weighting sensitivity checks

The URL-weighted estimate is sensitive to how URLs are grouped. One URL was selected at random from each of the 6,526 domains already represented in the URL sample (seed `2027`). This is a sensitivity check on sampled domains, **not** a uniform sample of every domain in the full DeepURLBench corpus. Its prevalence is 17.59% phishing; an always-phishing baseline has F1 `0.2992`. Model F1 is 0.301–0.305, effectively near that trivial baseline. In the leave-largest-domain-out check, removing 919 URLs from the largest domain leaves 7,813 URLs (2,216 phishing; 28.36%); the always-phishing F1 is `0.4419`, while model F1 is 0.455–0.458. The largest domain's sampled rows were all labeled phishing.

| Model | URL-weighted F1 | One URL per sampled domain F1 | Without largest domain F1 |
|---|---:|---:|---:|
| Logistic Regression | 0.5485 | 0.3047 | 0.4582 |
| Random Forest | 0.5466 | 0.3021 | 0.4559 |
| XGBoost | 0.5462 | 0.3014 | 0.4553 |

The conclusion depends strongly on the weighting unit and domain composition. This is evidence that the sampled URL-weighted point estimates are not stable enough for a broad generalization claim. A true uniform sample of eligible registered domains from the full external corpus would be a stronger next evaluation. Full sensitivity metrics and intervals are in [`results/deepurlbench_external_evaluation.json`](results/deepurlbench_external_evaluation.json).

These results are conditional on one external source, one seeded sample, dataset-provided labels, and a single fit per model. They do not establish future performance or isolate domain shift from source and label differences. DeepURLBench's first-seen period overlaps the likely collection period of PhiUSIIL; excluding overlapping registered domains prevents that form of train/test overlap but cannot remove every source or label bias.

## Reproduction

After building the ML image with the optional pinned Parquet dependency:

```sh
docker compose build ml-service
docker compose run --rm --no-deps ml-service python -m app.evaluate_external \
  --phiusiil /app/data/PhiUSIIL_Phishing_URL_Dataset.csv \
  --deepurlbench /app/data/external/DeepURLBench/urls_without_dns.parquet \
  --sample-size 10000 --sampling-seed 42026 --bootstrap-repetitions 2000
```

The aggregate report is written to `/app/artifacts/deepurlbench_external_evaluation.json`. It contains dataset hashes and metrics, but no raw URLs. Keep both source data files local and do not add them to Git.
