# Beyond Random Splits: Evaluating Phishing URL Detection on Unseen Domains and External Data

> **Working draft.** This is a starting point for a student paper, not a submission-ready manuscript. Verify dataset citations, label provenance, venue requirements, and all results before submitting. DeepURLBench is listed as CC BY-NC 4.0; this draft is for non-commercial research, and the raw dataset is not redistributed.

## Research question

How well do URL-only phishing classifiers trained on PhiUSIIL perform on URLs from registered domains absent from the training data, compared with their within-dataset cross-validation performance?

## Results (draft)

### Within-dataset evaluation

In repeated five-fold evaluation on PhiUSIIL, the three classifiers achieved pooled out-of-fold F1 scores between 0.9669 and 0.9781 under random stratified splits, and between 0.9647 and 0.9746 when folds were grouped by registered domain. These results show that the models fit this dataset well under both tested split protocols. They do not, by themselves, establish performance on URLs collected from a different source or at a later time. Full methods and fold results are documented in [`experiment_protocol.md`](experiment_protocol.md).

### External evaluation on DeepURLBench

We evaluated the three fixed classifiers on a deterministic uniform sample of 10,000 benign/phishing URL rows from DeepURLBench after fitting each model on all 235,795 PhiUSIIL rows. Malware rows were excluded. We removed exact/canonical URL overlaps and all registered domains present in PhiUSIIL, then removed duplicate canonical URLs. The final URL-weighted test contains 8,732 URLs from 6,526 unseen registered domains (5,597 benign and 3,135 phishing). Multiple distinct URLs per domain, including three domains with both labels, were retained; bootstrap resampling groups all URLs from a domain together. The threshold was fixed at 0.5 before external scoring.

| Model | Precision | Recall | F1 (95% domain-bootstrap interval) | ROC-AUC | Brier score |
|---|---:|---:|---:|---:|---:|
| Logistic Regression | 0.3831 | 0.9649 | 0.5485 [0.3349, 0.6926] | 0.5937 | 0.5630 |
| Random Forest | 0.3818 | 0.9614 | 0.5466 [0.3308, 0.6917] | 0.6042 | 0.5593 |
| XGBoost | 0.3817 | 0.9595 | 0.5462 [0.3305, 0.6913] | 0.5723 | 0.5670 |
| Always predict phishing | 0.3590 | 1.0000 | 0.5284 | 0.5000 | 0.6410 |

At the fixed threshold, the models labeled approximately 90.2%–90.4% of the URL-weighted sample as phishing, although 35.9% carried the phishing label. Their F1 scores (0.546–0.548) are only modestly above the always-phishing baseline (0.528), and ROC-AUC remains weak (0.572–0.604). More importantly, the sensitivity checks change the interpretation:

| Model | URL-weighted F1 | One URL per sampled domain F1 | F1 without largest domain |
|---|---:|---:|---:|
| Logistic Regression | 0.5485 | 0.3047 | 0.4582 |
| Random Forest | 0.5466 | 0.3021 | 0.4559 |
| XGBoost | 0.5462 | 0.3014 | 0.4553 |
| Always-phishing baseline | 0.5284 | 0.2992 | 0.4419 |

The one-URL-per-domain check selects one URL from each domain represented in the original URL sample (seed `2027`); it is not a uniform sample of every DeepURLBench domain. The largest domain contributes 919 URLs, all labeled phishing. Removing it lowers model F1 to about 0.455–0.458. These changes show that the estimated performance depends substantially on whether URLs or domains receive more weight. The high within-PhiUSIIL cross-validation scores therefore did not transfer robustly to this external sample. This is not a measurement of live-web accuracy or proof that domain shift alone caused the degradation.

The 95% F1 intervals are percentile bootstrap intervals that resample registered domains and keep all sampled URLs from each selected domain together. They are wide and conditional on this one sample and the fitted models; they do not capture uncertainty from dataset choice, label generation, or model refitting. See [`dataset_audit_deepurlbench.md`](dataset_audit_deepurlbench.md) and [`results/deepurlbench_external_evaluation.json`](results/deepurlbench_external_evaluation.json) for the full sampling audit, sensitivity metrics, and intervals.

## Discussion (draft)

The large gap between within-dataset cross-validation and external performance cautions against treating a random or domain-disjoint split from one dataset as sufficient evidence of generalization. Even a model that performs well on held-out examples from its training source may behave very differently when URL populations, collection methods, or labeling practices change. The poor external ranking and the models' high rate of phishing predictions are consistent with a substantial source/distribution mismatch in this experiment. Because the datasets differ in more than domain identity, the experiment cannot attribute the performance change to one cause.

The practical takeaway is not that these models are useless in every setting, nor that the hybrid UrlXplain application has these exact metrics. This evaluation isolates the three URL-feature classifiers; it does not evaluate Google Safe Browsing, local blocklists, trusted-host rules, user behavior, or the complete application workflow. Rather, the result shows why external, carefully audited evaluation is necessary before making claims about deployment quality.

## Limitations (draft)

1. **One external source and one fixed sample.** This evaluation uses a single deterministic sample from DeepURLBench. It should be repeated on at least one additional dataset whose examples and source are independently audited.
2. **The sample's class balance is dataset-specific, not a deployment estimate.** We uniformly sampled URL rows from DeepURLBench's benign/phishing pool, then removed exact URL and PhiUSIIL-domain overlaps and duplicate canonical URLs. The final sample is 35.9% phishing, but that source-dataset rate is not an estimate of real-world traffic prevalence. Precision, F1, and accuracy depend on prevalence and must not be interpreted as expected operational rates.
3. **Source, feature, and label differences are confounded.** DeepURLBench and PhiUSIIL are distinct datasets, so this does not isolate domain shift from differences in collection, time, URL composition, or label-generation procedures. DeepURLBench's paper describes labels based on VirusTotal vendor verdicts and quality thresholds; its `benign` label means no selected high-quality vendor flagged the URL under that procedure, not independently confirmed harmlessness. The PhiUSIIL abstract says its dataset construction used downloaded webpages and HTML-derived features, but neither the abstract nor accessible UCI summary specifies the exact per-URL label-verification rule. Our experiment recomputes URL-only features and did not independently verify either dataset's labels. The two datasets' labeling procedures therefore cannot be assumed equivalent.
4. **Not a future-only temporal test.** DeepURLBench `first_seen` dates span 2011-08-11 to 2023-03-06, but PhiUSIIL does not provide corresponding per-row timestamps for this experiment. The test therefore cannot support a claim about future-only detection.
5. **Uncertainty is conditional and clusters are uneven.** The domain bootstrap captures variation across the sampled test domains, conditional on the fixed sample and fitted models. One eTLD+1 contributes 919 URLs, all phishing-labeled, and the one-URL-per-sampled-domain and leave-largest-domain-out checks materially change F1. The one-URL check is not a uniform sample of all eligible domains. The bootstrap also does not account for training-set sampling, model refitting, dataset-source uncertainty, or uncertainty in labels.
6. **Fixed threshold and model scope.** The threshold was fixed at 0.5 and was not tuned on the external test. The result covers three URL-feature classifiers, not Google Safe Browsing or the complete hybrid service. A future operating threshold must be selected using a separate validation set and then evaluated once on a held-out test set.
7. **License and reproducibility constraints.** The DeepURLBench card lists CC BY-NC 4.0. Cite the source, do not redistribute the raw file, and confirm compatibility with the intended venue or supervisor before publication. The downloaded source file is ignored by Git; reproduction requires authorized access to the same data and the documented version/hash.

## What to do before calling this paper finished

- The supplied PhiUSIIL abstract confirms webpage/HTML feature extraction but not the label-verification rule. If full text remains unavailable, cite the accessible source and state this limitation plainly; do not invent a labeling procedure. Details are recorded in [`label_provenance.md`](label_provenance.md).
- Treat DeepURLBench's labels as the authors' VirusTotal-based heuristic labels, not perfect ground truth. Do not infer more than the sources state.
- Draw a reproducible uniform sample of eligible registered domains from the full DeepURLBench corpus (the current one-URL check only covers domains represented in the URL sample), then audit and evaluate a second independently sourced dataset if time permits.
- Keep external data for final testing. If selecting a different decision threshold, choose it on training/validation data only, never by optimizing this reported test.
- Add a related-work section using sources you have personally checked, and cite the original datasets and feature/model methods.
- Ask a supervisor, librarian, or venue contact to confirm citation and non-commercial license compatibility. This is research guidance, not legal advice.
- Reproduce the experiment from the documented commands and hashes, then have someone else check the split, metrics, and claims before submission.

## Project references to complete

- PhiUSIIL: Prasad and Chandra, [UCI dataset page](https://archive.ics.uci.edu/dataset/967/phiusiil%2Bphishing%2Burl%2Bdataset), dataset DOI/paper DOI `10.1016/j.cose.2023.103545`. Verify the original full paper for the exact labeling procedure before submission.
- DeepURLBench: Schvartzman et al., [*A New Dataset and Methodology for Malicious URL Classification*](https://arxiv.org/abs/2501.00356); cite the dataset repository and its pinned revision as recorded in [`dataset_audit_deepurlbench.md`](dataset_audit_deepurlbench.md).
- Related work on URL phishing detection and dataset/domain shift: add only papers you have read and verified.
