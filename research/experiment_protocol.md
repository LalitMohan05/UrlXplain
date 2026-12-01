# UrlXplain research experiment

## Working paper title

**Beyond Random Splits: Evaluating Explainable Phishing URL Detection Under Domain Shift**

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

Both protocols use five folds and repeat with seeds `42`, `43`, and `44`, with a fixed probability threshold of `0.5`. Each URL receives one out-of-fold prediction per repeat; pooled repeated OOF scores therefore contain three predictions per row. The report shows fold standard deviation across all 15 fold runs and repeat-level standard deviation across the three per-seed pooled metrics; neither is a confidence interval. The trained-model evaluation excludes the trusted-host policy, local blocklist, and Google Safe Browsing. Thus, these results describe the classifiers, not the complete hybrid decision path.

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

The result is still preliminary: the three seeds reuse the same dataset and do not replace an independent cross-dataset or temporal evaluation. The dataset may contain label noise or collection-specific patterns, and these results do not prove the system is “pinpoint accurate.”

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

The report is written to `ml-service/artifacts/research_evaluation.json` in the persistent artifacts volume. For a local Python environment, install `ml-service/requirements-research.txt` in addition to the normal ML requirements. The source command and fold metadata are in `ml-service/app/evaluate.py`.

## Next steps before submitting a paper

1. Add confidence intervals bootstrapped by registered domain; the current repeat/fold standard deviations are not confidence intervals.
2. Evaluate on a genuinely independent labeled dataset with compatible URL and label semantics.
3. Run ablations for homepage canonicalization and feature groups, keeping all preprocessing inside each training fold.
4. Decide the operating threshold on validation data, not on the final test folds, and report its false-positive/false-negative tradeoff.
5. Add related-work citations from sources you have read and verify the PhiUSIIL citation/license. Do not describe Google Safe Browsing or the local policy as model results unless they are separately evaluated.
