# UrlXplain research experiment

## Working paper title

**Beyond Random Splits: Evaluating Phishing URL Detection on Unseen Domains and External Data**

## Research question

How much does phishing-URL classifier performance change when evaluation URLs come from registered domains absent from training, compared with an ordinary stratified random split?

## Hypothesis

A domain-disjoint split may produce lower scores and greater fold-to-fold variation because it prevents the same registered domain from appearing in training and test data. This is a hypothesis to test, not a result to assume.

## Dataset and labels

- Dataset: PhiUSIIL Phishing URL (Website) CSV supplied in `data/PhiUSIIL_Phishing_URL_Dataset.csv`.
- Rows used: 235,795.
- Labels in the source: 134,850 legitimate (`1`) and 100,945 phishing (`0`).
- URL source: the raw `URL` column. The same 25 deterministic lexical/structural features are extracted in training and inference.
- The training target remains `1 = legitimate`, `0 = phishing`; evaluation metrics map phishing to the positive class.
- UCI metadata confirms these label meanings and describes the records as URLs with corresponding webpages. Its accessible summary does not state the exact source/verification rule used to assign each binary label; this is a remaining source-paper check, not evidence that the labels are wrong.
- A source-based comparison of both datasets' label procedures is in [`label_provenance.md`](label_provenance.md).
- Dataset SHA-256 for this run: `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6`.
- Full machine-readable fold results and software versions: [`results/phiusiil_5fold_evaluation.json`](results/phiusiil_5fold_evaluation.json).

Check the dataset's source citation and license before submission. The dataset CSV is intentionally not committed to this repository.

## Experimental protocol

Three classifiers use the same extracted features and fixed settings from `ml-service/app/train.py`:

- Logistic Regression: `StandardScaler`, `max_iter=1500`, `class_weight=balanced`, seed `42`.
- Random Forest: 140 trees, `max_depth=18`, `min_samples_leaf=2`, `class_weight=balanced_subsample`, seed `42`.
- XGBoost: 130 trees, `max_depth=5`, learning rate `0.08`, row/column subsampling `0.9`, `logloss`, seed `42`.

Each classifier is refit within each fold. We compare:

1. **Random stratified 5-fold CV:** rows are split while preserving label proportions; registered domains can overlap between training and test folds.
2. **Registered-domain-disjoint stratified 5-fold CV:** all URLs sharing the same eTLD+1 are kept together. eTLD+1 is calculated with the offline Public Suffix List bundled with `tldextract`; the run performs no list download.

Both protocols use five folds and repeat with seeds `42`, `43`, and `44`, with a fixed probability threshold of `0.5`. Each URL receives one out-of-fold prediction per repeat; pooled repeated OOF scores therefore contain three predictions per row. The report shows fold standard deviation across all 15 fold runs and repeat-level standard deviation across the three per-seed pooled metrics; neither is a confidence interval. In addition, a paired percentile bootstrap resamples registered domains with replacement (1,000 repetitions, seed `2026` by default), keeping all URLs and repeated predictions from each selected domain together. It reports 95% intervals for F1 under both protocols and the paired domain-disjoint-minus-random F1 difference. These intervals quantify domain-sampling uncertainty conditional on the observed repeated out-of-fold predictions; they do not capture all model-training or dataset-source uncertainty. The trained-model evaluation excludes the trusted-host policy, local blocklist, and Google Safe Browsing. Thus, these results describe the classifiers, not the complete hybrid decision path.

## Preliminary results

Values below are pooled repeated out-of-fold results (each row has one out-of-fold prediction for each of three seeds). `F1 repeat mean ± SD` summarizes per-seed pooled F1 across seeds `42`, `43`, and `44`; it is **not** a confidence interval.

| Split | Model | Precision | Recall | F1 (pooled repeated OOF) | F1 (repeat mean ± SD) | ROC-AUC | Brier (lower is better) |
|---|---|---:|---:|---:|---:|---:|---:|
| Random | Logistic Regression | 0.97747 | 0.95650 | 0.96687 | 0.96687 ± 0.00009 | 0.98854 | 0.02333 |
| Random | Random Forest | 0.98824 | 0.96798 | 0.97801 | 0.97801 ± 0.00004 | 0.99143 | 0.01624 |
| Random | XGBoost | 0.98979 | 0.96673 | 0.97812 | 0.97812 ± 0.00006 | 0.99137 | 0.01612 |
| Domain-disjoint | Logistic Regression | 0.97755 | 0.95225 | 0.96473 | 0.96473 ± 0.00065 | 0.98836 | 0.02430 |
| Domain-disjoint | Random Forest | 0.98786 | 0.96169 | 0.97460 | 0.97460 ± 0.00010 | 0.99076 | 0.01833 |
| Domain-disjoint | XGBoost | 0.98972 | 0.95809 | 0.97364 | 0.97364 ± 0.00099 | 0.99093 | 0.01838 |

Across random folds, 2,827–2,923 registered domains overlapped between train and test in each fold. Domain-disjoint folds had zero overlap. In this dataset and protocol, domain-disjoint pooled F1 was about 0.21–0.45 percentage points lower than random-split F1. Random Forest had the highest domain-disjoint F1 (0.97460); XGBoost had the highest random-split F1 (0.97812). This is a within-dataset comparison, not evidence of equivalent performance on future or external URLs.

A paired registered-domain bootstrap (1,000 resamples; 95% percentile intervals) estimated the domain-disjoint minus random-split F1 difference as follows:

| Model | F1 difference (domain-disjoint − random) | 95% domain-bootstrap interval (percentage points) |
|---|---:|---:|
| Logistic Regression | −0.21 pp | [−0.52, 0.01] |
| Random Forest | −0.34 pp | [−0.72, −0.05] |
| XGBoost | −0.45 pp | [−0.94, −0.04] |

The interval includes zero for Logistic Regression but not for the two tree models in this conditional bootstrap. This is not a causal test of domain shift and does not establish performance on future data: the bootstrap resamples the existing domains and conditions on the cross-validation predictions, without refitting models for each resample. The dataset may contain label noise or collection-specific patterns, and these results do not prove the system is “pinpoint accurate.”

## External evaluation on DeepURLBench

To check whether the PhiUSIIL results transfer to another source, the three fixed model configurations were refit on all 235,795 PhiUSIIL rows and tested on a deterministic uniform URL-row sample from DeepURLBench (seed `42026`). Malware rows were excluded. Exact canonical URL overlaps and all eTLD+1 overlaps with PhiUSIIL were removed, and duplicate canonical test URLs were dropped. Multiple distinct URLs from an unseen registered domain were retained; URLs from each domain are kept together in the domain-clustered bootstrap. The updated test's counts and metrics are recorded in [`dataset_audit_deepurlbench.md`](dataset_audit_deepurlbench.md) and [`results/deepurlbench_external_evaluation.json`](results/deepurlbench_external_evaluation.json). The threshold remains `0.5`. DeepURLBench `first_seen` dates are descriptive only; this is not a future-only temporal test because PhiUSIIL has no corresponding per-row timestamps.

| Model | Precision | Recall | F1 | 95% domain-bootstrap F1 interval | ROC-AUC | Brier score |
|---|---:|---:|---:|---:|---:|---:|
| Logistic Regression | 0.3831 | 0.9649 | 0.5485 | [0.3349, 0.6926] | 0.5937 | 0.5630 |
| Random Forest | 0.3818 | 0.9614 | 0.5466 | [0.3308, 0.6917] | 0.6042 | 0.5593 |
| XGBoost | 0.3817 | 0.9595 | 0.5462 | [0.3305, 0.6913] | 0.5723 | 0.5670 |

The final sample has 8,732 URLs from 6,526 unseen registered domains (5,597 benign; 3,135 phishing; 35.90% phishing), including multiple distinct URLs per domain where sampled. One phishing-labeled domain contributes 919 URLs (10.5% of the sample). At threshold `0.5`, models flag about 90.2–90.4% of URLs as phishing. On URL-weighted metrics, F1 is 0.546–0.548 versus 0.528 for an always-phishing baseline. In a sensitivity check selecting one random URL from each domain represented in the sample, F1 falls to 0.301–0.305 (baseline 0.299); removing the largest domain gives F1 0.455–0.458 (baseline 0.442). Thus estimates depend strongly on URL-versus-domain weighting. The one-URL sensitivity is not a uniform sample of every eligible DeepURLBench domain. ROC-AUC is weak (0.572–0.604), and URL-weighted 95% domain-cluster bootstrap intervals are wide. These results show poor and sample-sensitive external transfer, not live-web performance or proof that domain shift alone caused the degradation.

The external evaluation procedure, sampling audit, file hashes, metrics, and license notes are documented in [`dataset_audit_deepurlbench.md`](dataset_audit_deepurlbench.md); machine-readable metrics are in [`results/deepurlbench_external_evaluation.json`](results/deepurlbench_external_evaluation.json). DeepURLBench is listed as CC BY-NC 4.0; the raw dataset is not committed or redistributed.

## Metrics

- **Precision:** of URLs flagged as phishing, the fraction labeled phishing.
- **Recall:** of phishing URLs, the fraction detected.
- **F1:** harmonic mean of precision and recall.
- **ROC-AUC:** ranking ability across thresholds.
- **Brier score:** squared probability error; lower is better, but it does not alone establish calibration.
- **Confusion matrix:** TP, FP, TN, FN are included in the JSON results.

## Reproduce the run

With Docker Compose:

```sh
docker compose run --rm --no-deps ml-service python -m app.evaluate \\
  --research-dataset /app/data/PhiUSIIL_Phishing_URL_Dataset.csv --folds 5 --repeats 3
```

The report is written to `ml-service/artifacts/research_evaluation.json` in the persistent artifacts volume. The run refits 90 model/fold combinations plus the bootstrap calculation, so expect it to take several minutes. For a local Python environment, install `ml-service/requirements-research.txt` in addition to the normal ML requirements. To use more bootstrap repetitions, add `--bootstrap-repetitions 5000`; this improves Monte Carlo precision but does not remove the stated conditional-on-predictions limitation. The source command and fold metadata are in `ml-service/app/evaluate.py`.

## Next steps before submitting a paper

1. Repeat external evaluation on a second independently sourced dataset, and document any source/label overlap before describing it as independent.
2. Select an operating threshold on validation data (not the external test) and report the false-positive/false-negative tradeoff; the present external scores use the pre-fixed `0.5` threshold.
3. Run ablations for homepage canonicalization and feature groups, keeping all preprocessing inside each training fold.
4. Add related-work citations from sources you have read and verify dataset citations and reuse terms. Do not describe Google Safe Browsing or the local policy as model results unless they are separately evaluated.
