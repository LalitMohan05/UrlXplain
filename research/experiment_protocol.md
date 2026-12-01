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

To assess transfer to another source, the three fixed model configurations were refit on all 235,795 PhiUSIIL rows and evaluated on two distinct samples from DeepURLBench's benign/phishing pool; malware was excluded and the threshold stayed at `0.5`. The **primary estimate** samples 10,000 eligible eTLD+1 domains uniformly from the full corpus using bottom-k seeded hash priorities (seed `42027`), after excluding domains present in PhiUSIIL, then chooses one seeded-random URL per selected domain. The **comparison estimate** separately samples URL rows uniformly (seed `42026`), removes exact canonical URL and training-domain overlaps, and retains multiple distinct URLs from a test domain. Both use the same 25 recomputed lexical URL features. Full sampling details and metrics are in [`dataset_audit_deepurlbench.md`](dataset_audit_deepurlbench.md) and [`results/deepurlbench_external_evaluation.json`](results/deepurlbench_external_evaluation.json). DeepURLBench `first_seen` dates are descriptive only; this is not a future-only temporal test because PhiUSIIL has no corresponding per-row timestamps.

### Primary: uniform sample of unseen registered domains

| Model | Precision | Recall | F1 (95% domain-bootstrap interval) | ROC-AUC | Brier score |
|---|---:|---:|---:|---:|---:|
| Logistic Regression | 0.0712 | 0.8450 | 0.1313 [0.1212, 0.1407] | 0.5406 | 0.7438 |
| Random Forest | 0.0698 | 0.8316 | 0.1288 [0.1187, 0.1381] | 0.5650 | 0.7363 |
| XGBoost | 0.0695 | 0.8271 | 0.1282 [0.1181, 0.1375] | 0.6003 | 0.7496 |
| Always predict phishing | 0.0671 | 1.0000 | 0.1258 | 0.5000 | 0.9329 |

This sample contains 10,000 domains (9,329 benign and 671 phishing-labeled; 6.71% positive). Models flag about 79.7–79.9% of the sampled URLs as phishing. F1 is only marginally higher than the always-phishing baseline, and that baseline point is within every model's 95% domain-bootstrap interval. These results do not show clear improvement over the trivial baseline; they are not estimates of live-web performance or real-world prevalence.

### Comparison: uniform sample of URL rows

| Model | Precision | Recall | F1 (95% domain-bootstrap interval) | ROC-AUC | Brier score |
|---|---:|---:|---:|---:|---:|
| Logistic Regression | 0.3831 | 0.9649 | 0.5485 [0.3349, 0.6926] | 0.5937 | 0.5630 |
| Random Forest | 0.3818 | 0.9614 | 0.5466 [0.3308, 0.6917] | 0.6042 | 0.5593 |
| XGBoost | 0.3817 | 0.9595 | 0.5462 [0.3305, 0.6913] | 0.5723 | 0.5670 |
| Always predict phishing | 0.3590 | 1.0000 | 0.5284 | 0.5000 | 0.6410 |

After overlap filtering, this sample contains 8,732 URLs across 6,526 unseen domains (35.90% phishing); one domain contributes 919 phishing-labeled URLs. Models flag about 90.2–90.4% of rows as phishing. Their F1 is modestly above the point baseline, but intervals are wide and ROC-AUC weak. Sensitivity checks on this URL sample produce F1 0.301–0.305 when selecting one URL per represented domain and 0.455–0.458 after removing the largest domain; neither check is a uniform sample of all eligible domains. The differing prevalence and performance across sampling units make clear why the domain-uniform estimate is reported separately. Overall, the evidence indicates weak external transfer and strong sensitivity to sampling design, not pinpoint accuracy or a causal estimate of domain shift.

DeepURLBench is listed as CC BY-NC 4.0; the raw dataset is not committed or redistributed. See the audit for source-label caveats, license notes, and reproduction details.

## Second external evaluation on URL-Phish

As a second external source, we evaluated the same fixed classifiers on URL-Phish version 2 (Mendeley Data DOI `10.17632/65z9twcx3r.2`). We used only its raw URL and label columns, ignored its precomputed features, excluded all PhiUSIIL eTLD+1 domains, and sampled one URL uniformly from each of 10,000 eligible domains (seed `42028`). The CSV has no per-URL timestamp, so this is not a temporal test. The fixed threshold remains `0.5`.

| Model | Precision | Recall | F1 (95% domain-bootstrap interval) | F1 difference vs. always-phishing (95% paired interval) | ROC-AUC |
|---|---:|---:|---:|---:|---:|
| Logistic Regression | 0.0584 | 0.8603 | 0.1093 [0.0995, 0.1194] | +0.0152 [+0.0113, +0.0193] | 0.6828 |
| Random Forest | 0.0582 | 0.8603 | 0.1090 [0.0992, 0.1191] | +0.0149 [+0.0111, +0.0189] | 0.7030 |
| XGBoost | 0.0583 | 0.8603 | 0.1092 [0.0993, 0.1192] | +0.0150 [+0.0112, +0.0190] | 0.5948 |
| Always predict phishing | 0.0494 | 1.0000 | 0.0941 | — | 0.5000 |

The domain-uniform test sample contains 9,506 benign and 494 phishing-labeled URLs (4.94% positive). The paired bootstrap difference intervals are above zero conditional on the selected sample and fitted models, but precision is only about 5.8% and models flag roughly 73% of URLs as phishing. This is some ranking signal with a high false-positive burden, not deployment-ready classification. The 4.94% label share is sample-specific, not an estimate of real-world prevalence. Dataset, label, and model-training uncertainty remain outside these intervals. The dataset record lists CC BY 4.0; the CSV hash, label caveats, exact overlap counts, license notes, and full results are in [`dataset_audit_url_phish.md`](dataset_audit_url_phish.md) and [`results/url_phish_external_evaluation.json`](results/url_phish_external_evaluation.json). Raw data remains local and uncommitted.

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

1. A second external dataset (URL-Phish) has now been evaluated after strict training-domain exclusion. Before describing it as an independent replication, obtain the original PhiUSIIL source paper and check whether its upstream feeds overlap ROR or PhishTank; consider a third source if that provenance cannot be resolved.
2. Select an operating threshold on validation data (not the external test) and report the false-positive/false-negative tradeoff; the reported external scores use the pre-fixed `0.5` threshold.
3. Run ablations for homepage canonicalization and feature groups, keeping all preprocessing inside each training fold.
4. Add related-work citations from sources you have read and verify dataset citations and reuse terms. Do not describe Google Safe Browsing or the local policy as model results unless they are separately evaluated.
