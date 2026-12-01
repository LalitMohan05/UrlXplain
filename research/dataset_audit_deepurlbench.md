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

The evaluator `ml-service/app/evaluate_external.py` trains the fixed Logistic Regression, Random Forest, and XGBoost configurations on all 235,795 PhiUSIIL rows. It creates two separate deterministic test samples from the benign/phishing subset of DeepURLBench; malware is excluded. The same 25 lexical URL features are recomputed from raw URLs. DNS data and precomputed DeepURLBench features are not used.

**Primary estimate — uniform over eligible registered domains:** the evaluator scans the full Parquet corpus, excludes every eTLD+1 present in PhiUSIIL, assigns a seeded hash priority to each eligible domain, and uses bottom-k sampling to select 10,000 domains uniformly. For each selected domain it chooses one seeded-random URL row from that domain. Canonical URL overlaps are included within the excluded training domains; domains with missing hosts are ineligible. The domain-selection seed is `42027` (the URL-row seed plus one). This design gives each eligible domain equal sample weight, not each URL, and the chosen URL's dataset label is the observation. The audit counts 22,192,924 scanned rows and 10,000 selected unseen domains.

**Comparison estimate — uniform over URL rows:** a separate 10,000-row random-priority sample is drawn from the benign/phishing rows, using seed `42026`. After removing canonical URL and eTLD+1 overlap with PhiUSIIL and duplicate canonical URLs, 8,732 rows from 6,526 unseen domains remain. All distinct sampled URLs from those domains are retained, including URLs from domains with mixed labels. The bootstrap resamples domains and keeps their URL rows together.

In both samples, eTLD+1 is derived offline with `tldextract` and its bundled Public Suffix List; no network call is made for URL resolution or suffix data. The observed label fractions are properties of the source dataset and sampling unit, not estimates of live-web traffic prevalence. `first_seen` dates are descriptive only: because PhiUSIIL has no matching per-row timestamps, this is **not** a future-only temporal test. Threshold `0.5` was fixed before external evaluation.

## Results

The paired metric output is in [`results/deepurlbench_external_evaluation.json`](results/deepurlbench_external_evaluation.json). The primary uniform-domain sample contains 10,000 unseen registered domains and one URL per domain: 9,329 benign and 671 phishing-labeled URLs (6.71% phishing). An always-phishing prediction has F1 `0.1258` at this sample prevalence. F1 intervals below are 2,000-replicate 95% percentile bootstraps resampling the selected domains; they are conditional on this sample and models trained on PhiUSIIL.

| Model | Precision | Recall | F1 (95% domain-bootstrap interval) | ROC-AUC | Brier score |
|---|---:|---:|---:|---:|---:|
| Logistic Regression | 0.0712 | 0.8450 | 0.1313 [0.1212, 0.1407] | 0.5406 | 0.7438 |
| Random Forest | 0.0698 | 0.8316 | 0.1288 [0.1187, 0.1381] | 0.5650 | 0.7363 |
| XGBoost | 0.0695 | 0.8271 | 0.1282 [0.1181, 0.1375] | 0.6003 | 0.7496 |
| Always predict phishing | 0.0671 | 1.0000 | 0.1258 | 0.5000 | 0.9329 |

At threshold `0.5`, all three models flag about 79.7%–79.9% of the domain-uniform sample as phishing, although only 6.71% of selected domains' sampled URLs have the phishing label. F1 is only slightly above the always-phishing baseline, and that baseline value lies inside each model's bootstrap interval; these results provide no clear evidence of useful improvement over the trivial classifier on this sample. ROC-AUC is also weak (0.541–0.600). Do not interpret the sample's 6.71% label fraction or these scores as real-world prevalence or live-web performance.

### URL-weighted comparison and sensitivity checks

The separate URL-row sample contains 8,732 URLs from 6,526 unseen registered domains: 5,597 benign and 3,135 phishing (35.90% phishing). Three mixed-label domains are retained. The median and 95th percentile are one URL per domain, but the largest domain contributes 919 URLs (10.5% of the sample); those rows are all labeled phishing. Its always-phishing baseline F1 is `0.5284`.

| Model | URL-weighted F1 (95% domain-bootstrap interval) | URL-row sample, one URL per represented domain F1 | URL-row sample without largest domain F1 |
|---|---:|---:|---:|
| Logistic Regression | 0.5485 [0.3349, 0.6926] | 0.3047 | 0.4582 |
| Random Forest | 0.5466 [0.3308, 0.6917] | 0.3021 | 0.4559 |
| XGBoost | 0.5462 [0.3305, 0.6913] | 0.3014 | 0.4553 |
| Always-phishing baseline | 0.5284 | 0.2992 | 0.4419 |

The URL-weighted models flag about 90.2% of URLs as phishing despite 35.90% phishing prevalence; their F1 is only modestly above that sample's always-phishing point baseline, with wide domain-bootstrap intervals and weak ROC-AUC (0.572–0.604). The one-URL-per-represented-domain and leave-largest-domain-out rows are sensitivities of this URL sample, not independent uniform samples of all eligible domains. Taken together, the primary domain-uniform estimate and URL-weighted comparison show that reported performance depends on sampling unit and composition; neither supports a broad or live-web generalization claim.

These results are conditional on one external source, seeded samples, dataset-provided labels, and a single fit per model. They do not establish future performance or isolate domain shift from source and label differences. DeepURLBench's first-seen period overlaps the likely collection period of PhiUSIIL; excluding overlapping registered domains prevents that form of train/test overlap but cannot remove every source or label bias.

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

The aggregate report is written to `/app/artifacts/deepurlbench_external_evaluation.json`. It scans the Parquet once for the URL-row sample and once for the full-corpus uniform-domain sample. The report contains dataset hashes and aggregate metrics, but no raw URLs. Keep both source data files local and do not add them to Git.
