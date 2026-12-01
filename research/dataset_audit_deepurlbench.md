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

The evaluator `ml-service/app/evaluate_external.py` trains the fixed Logistic Regression, Random Forest, and XGBoost configurations on all 235,795 PhiUSIIL rows. It then draws a deterministic, label-stratified uniform row sample of 5,000 benign and 5,000 phishing URLs from the full DeepURLBench Parquet file using seed `42026` and random priorities. Sampling uses only raw URLs, labels, and timestamps; it recomputes the same 25 lexical URL features as UrlXplain. It does not use DNS data or the dataset's precomputed features.

Before scoring, the evaluator removes canonical URL matches and all eTLD+1 domains present in PhiUSIIL, retains one URL per unseen registered domain, and removes domains with both benign and phishing labels. eTLD+1 is derived offline with `tldextract` and its bundled Public Suffix List. No network call is made for URL resolution or suffix data.

For this seeded sample:

- 4 benign and 13 phishing sample rows were exact/canonical URL matches to PhiUSIIL and were excluded.
- 661 benign and 574 phishing sample rows were on PhiUSIIL eTLD+1 domains and were excluded.
- Two external eTLD+1 groups with both labels were excluded.
- The final test has 4,186 benign and 1,620 phishing URLs, exactly one URL per each of 5,806 registered domains.
- Test `first_seen` spans 2011-08-11 through 2023-03-06. This is **not** described as a future-only temporal test because PhiUSIIL does not provide matching per-row timestamps.
- The final test phishing prevalence is 27.90%. Threshold `0.5` is fixed before external evaluation.

## Results

The paired metric output is in [`results/deepurlbench_external_evaluation.json`](results/deepurlbench_external_evaluation.json). F1 intervals are 2,000-resample 95% percentile bootstraps over the test's registered domains, conditional on the fixed sample and fitted models.

| Model | Precision | Recall | F1 | 95% domain-bootstrap F1 interval | ROC-AUC | Brier score |
|---|---:|---:|---:|---:|---:|---:|
| Logistic Regression | 0.2870 | 0.9025 | 0.4355 | [0.4209, 0.4506] | 0.5357 | 0.6425 |
| Random Forest | 0.2851 | 0.8969 | 0.4327 | [0.4177, 0.4478] | 0.5664 | 0.6395 |
| XGBoost | 0.2847 | 0.8938 | 0.4319 | [0.4170, 0.4469] | 0.6022 | 0.6486 |

The always-phishing baseline has F1 `0.4363` on this 27.90%-phishing sample. At the fixed 0.5 threshold, each trained model predicts phishing for about 87.6–87.8% of URLs and scores around the always-phishing baseline. This indicates severe cross-dataset degradation and a strong probability/distribution shift in this sample; the F1 values must not be described as useful real-world accuracy. ROC-AUC is also weak (0.536–0.602).

These results are preliminary and conditional on one sample, dataset labeling, and a single fit per model. They do not establish future performance or isolate domain shift from all other source differences. DeepURLBench's first-seen period overlaps the likely collection period of PhiUSIIL; the strict unseen-domain filtering prevents registered-domain overlap, but cannot resolve every possible source or label bias.

## Reproduction

After building the ML image with the optional pinned Parquet dependency:

```sh
docker compose build ml-service
docker compose run --rm --no-deps ml-service python -m app.evaluate_external \
  --phiusiil /app/data/PhiUSIIL_Phishing_URL_Dataset.csv \
  --deepurlbench /app/data/external/DeepURLBench/urls_without_dns.parquet \
  --sample-per-class 5000 --sampling-seed 42026 --bootstrap-repetitions 2000
```

The aggregate report is written to `/app/artifacts/deepurlbench_external_evaluation.json`. It contains dataset hashes and metrics, but no raw URLs. Keep both source data files local and do not add them to Git.
