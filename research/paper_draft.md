# Beyond Random Splits: Evaluating Phishing URL Detection on Unseen Domains and External Data

> **Working draft.** This is a starting point for a student paper, not a submission-ready manuscript. Verify dataset citations, label provenance, venue requirements, and all results before submitting. DeepURLBench is listed as CC BY-NC 4.0; this draft is for non-commercial research, and the raw dataset is not redistributed.

## Research question

How well do URL-only phishing classifiers trained on PhiUSIIL perform on URLs from registered domains absent from the training data, compared with their within-dataset cross-validation performance?

## Results (draft)

### Within-dataset evaluation

In repeated five-fold evaluation on PhiUSIIL, the three classifiers achieved pooled out-of-fold F1 scores between 0.9669 and 0.9781 under random stratified splits, and between 0.9647 and 0.9746 when folds were grouped by registered domain. These results show that the models fit this dataset well under both tested split protocols. They do not, by themselves, establish performance on URLs collected from a different source or at a later time. Full methods and fold results are documented in [`experiment_protocol.md`](experiment_protocol.md).

### External evaluation on DeepURLBench

We refit the three fixed classifiers on all 235,795 PhiUSIIL rows and evaluated them on DeepURLBench, excluding malware and using the fixed probability threshold of 0.5. To distinguish the effect of the sampling unit, we report two samples separately. The **primary domain-uniform sample** was constructed by selecting 10,000 eligible eTLD+1 domains uniformly from the full corpus with a seeded bottom-k hash sampler, after excluding domains present in PhiUSIIL; one seeded-random URL was then selected per domain. The **URL-weighted comparison sample** was independently drawn uniformly from eligible URL rows, with exact canonical URL and training-domain overlaps removed and multiple URLs per unseen domain retained. Both samples use the same 25 URL-only features recomputed from raw URL strings; no URL was visited or resolved.

#### Primary result: uniform sample of unseen domains

| Model | Precision | Recall | F1 (95% domain-bootstrap interval) | ROC-AUC | Brier score |
|---|---:|---:|---:|---:|---:|
| Logistic Regression | 0.0712 | 0.8450 | 0.1313 [0.1212, 0.1407] | 0.5406 | 0.7438 |
| Random Forest | 0.0698 | 0.8316 | 0.1288 [0.1187, 0.1381] | 0.5650 | 0.7363 |
| XGBoost | 0.0695 | 0.8271 | 0.1282 [0.1181, 0.1375] | 0.6003 | 0.7496 |
| Always predict phishing | 0.0671 | 1.0000 | 0.1258 | 0.5000 | 0.9329 |

The primary sample contains 10,000 unseen domains: 9,329 benign-labeled and 671 phishing-labeled selected URLs (6.71% phishing). At threshold 0.5, models flag approximately 79.7%–79.9% of the selected URLs as phishing. Their F1 scores are only slightly above the always-phishing baseline, and the baseline F1 lies within each model's domain-bootstrap interval. Thus, this experiment does not show clear improvement over the trivial baseline on the sampled domains. The 6.71% label fraction is a property of this dataset and sampling procedure, not a real-world prevalence estimate.

#### Comparison result: uniform sample of URL rows

| Model | Precision | Recall | F1 (95% domain-bootstrap interval) | ROC-AUC | Brier score |
|---|---:|---:|---:|---:|---:|
| Logistic Regression | 0.3831 | 0.9649 | 0.5485 [0.3349, 0.6926] | 0.5937 | 0.5630 |
| Random Forest | 0.3818 | 0.9614 | 0.5466 [0.3308, 0.6917] | 0.6042 | 0.5593 |
| XGBoost | 0.3817 | 0.9595 | 0.5462 [0.3305, 0.6913] | 0.5723 | 0.5670 |
| Always predict phishing | 0.3590 | 1.0000 | 0.5284 | 0.5000 | 0.6410 |

After filtering, the URL-weighted comparison contains 8,732 URLs from 6,526 unseen domains (35.90% phishing). One domain contributes 919 phishing-labeled URLs. Models flag about 90.2%–90.4% of rows as phishing. Their F1 scores are modestly above the point baseline, but the domain-bootstrap intervals are wide and ROC-AUC is weak. Sensitivity checks on this URL sample yield F1 0.301–0.305 when selecting one URL per represented domain and 0.455–0.458 after removing the largest domain. The one-per-domain sensitivity only covers domains already in the URL sample; it is not a uniform sample of the full eligible-domain population.

The large difference between these results illustrates that estimates depend on whether the sampling unit is a URL or a registered domain and on which labels are represented. The primary domain-uniform result is only marginally above its trivial baseline. Taken together, these experiments show weak and sampling-sensitive external transfer, not “pinpoint” or live-web accuracy. They do not isolate domain shift from differences in source population, collection, or label procedure. The bootstrap intervals condition on the selected samples and fitted models; they do not capture dataset-source, label, or model-training uncertainty. Full sampling details and machine-readable results are provided in [`dataset_audit_deepurlbench.md`](dataset_audit_deepurlbench.md) and [`results/deepurlbench_external_evaluation.json`](results/deepurlbench_external_evaluation.json).

### Second external evaluation on URL-Phish

We evaluated the same fixed models on URL-Phish version 2, using only raw URLs and labels. We removed all PhiUSIIL eTLD+1 domains and selected one URL per domain from a seeded uniform sample of 10,000 eligible domains. No precomputed URL-Phish features were used, and the decision threshold remained 0.5.

| Model | Precision | Recall | F1 (95% domain-bootstrap CI) | F1 difference vs. always-phishing (95% paired CI) | ROC-AUC |
|---|---:|---:|---:|---:|---:|
| Logistic Regression | 0.0584 | 0.8603 | 0.1093 [0.0995, 0.1194] | +0.0152 [+0.0113, +0.0193] | 0.6828 |
| Random Forest | 0.0582 | 0.8603 | 0.1090 [0.0992, 0.1191] | +0.0149 [+0.0111, +0.0189] | 0.7030 |
| XGBoost | 0.0583 | 0.8603 | 0.1092 [0.0993, 0.1192] | +0.0150 [+0.0112, +0.0190] | 0.5948 |
| Always predict phishing | 0.0494 | 1.0000 | 0.0941 | — | 0.5000 |

The 10,000-domain sample contains 9,506 benign and 494 phishing-labeled URLs (4.94% positive). Models flag approximately 72.8%–73.0% of URLs as phishing. Their F1 scores exceed the always-phishing baseline by about 0.015, with paired domain-bootstrap difference intervals above zero conditional on this sample and these fitted models. However, precision remains only about 5.8%, so the fixed-threshold predictions carry a high false-positive burden. ROC-AUC ranges from 0.595 to 0.703. This is limited ranking signal, not deployment-ready detection or real-world performance. URL-Phish has no per-URL timestamp, so this evaluation is not a temporal test. See [`dataset_audit_url_phish.md`](dataset_audit_url_phish.md) and [`results/url_phish_external_evaluation.json`](results/url_phish_external_evaluation.json) for source details, overlap audit, methods, and full results.

## Discussion (draft)

The high within-PhiUSIIL cross-validation scores did not transfer to either external source under the tested URL-only setup. On the domain-uniform DeepURLBench sample, F1 was close to the always-phishing baseline. On URL-Phish, F1 was modestly above its trivial baseline in a paired conditional bootstrap, but precision was very low because the classifiers labeled nearly three-quarters of the sample as phishing. Together, these results caution against treating random or domain-disjoint splits from a single dataset as sufficient evidence of generalization. They show weak and source-sensitive external performance, but do not isolate domain shift from changes in population, collection, and label procedures.

The practical takeaway is not that these models are useless in every setting, nor that the hybrid UrlXplain application has these exact metrics. This evaluation isolates the three URL-feature classifiers; it does not evaluate Google Safe Browsing, local blocklists, trusted-host rules, user behavior, or the complete application workflow. Rather, the result shows why external, carefully audited evaluation is necessary before making claims about deployment quality.

## Limitations (draft)

1. **Only two external sources.** DeepURLBench and URL-Phish are separate dataset releases and use different documented collection procedures, but their complete upstream feed provenance is not demonstrably disjoint. The study also uses multiple sampling designs within DeepURLBench; those are not independent replications. A third source and a source-provenance check against the full PhiUSIIL paper would strengthen the evidence.
2. **Sample class balances are not deployment estimates.** The domain-uniform DeepURLBench sample is 6.71% phishing-labeled; its URL-weighted comparison is 35.90%. The URL-Phish domain-uniform sample is 4.94%. These proportions arise from different sources and sampling units, not real-world traffic. Precision, F1, and accuracy depend on prevalence and must not be interpreted as expected operational rates.
3. **Source, feature, and label differences are confounded.** The experiments do not isolate domain shift from differences in collection, time, URL composition, or label-generation procedures. DeepURLBench labels use a VirusTotal vendor heuristic; its `benign` class is not independently verified harmlessness. URL-Phish describes ROR-derived benign URLs and PhishTank-sourced phishing reports, but supplies no per-URL evidence or timestamp in the CSV. The PhiUSIIL abstract describes downloaded webpages and HTML-derived features, but the exact per-URL label-verification rule remains unresolved. We recompute URL-only features and do not independently verify labels from any source. These label procedures cannot be assumed equivalent.
4. **Not a future-only temporal test.** DeepURLBench has `first_seen` dates, but PhiUSIIL has no corresponding per-row timestamps. The URL-Phish CSV also has no per-URL dates, despite the article reporting a collection period for its phishing subset. Neither external comparison supports a strict future-only claim.
5. **Uncertainty is conditional.** The domain bootstrap captures variation across selected test domains, conditional on each fixed sample and the fitted models. In the URL-weighted sample, one eTLD+1 contributes 919 phishing-labeled URLs, and one-URL-per-represented-domain and leave-largest-domain-out checks change F1; neither sensitivity check is a uniform sample of all eligible domains. The separate domain-uniform sample avoids weighting domains by their URL counts, but its bootstrap still does not account for training-set sampling, model refitting, dataset-source uncertainty, or uncertainty in labels.
6. **Fixed threshold and model scope.** The threshold was fixed at 0.5 and was not tuned on the external test. The result covers three URL-feature classifiers, not Google Safe Browsing or the complete hybrid service. A future operating threshold must be selected using a separate validation set and then evaluated once on a held-out test set.
7. **License and reproducibility constraints.** DeepURLBench is listed CC BY-NC 4.0 and URL-Phish version 2 CC BY 4.0. Attribute both sources, check upstream data terms and venue compatibility with a supervisor or librarian, and do not redistribute raw files in this repository. Reproduction requires the same source versions and documented hashes.

## What to do before calling this paper finished

- The supplied PhiUSIIL abstract confirms webpage/HTML feature extraction but not the label-verification rule. If full text remains unavailable, cite the accessible source and state this limitation plainly; do not invent a labeling procedure. Details are recorded in [`label_provenance.md`](label_provenance.md).
- Treat DeepURLBench's labels as VirusTotal-based heuristic labels and URL-Phish's labels as source-assigned ROR/PhishTank labels, not perfect ground truth. Do not infer more than the sources state.
- A second external dataset, URL-Phish version 2, has now been evaluated with strict domain exclusion. Next, verify the exact PhiUSIIL label and feed provenance from its full source paper and compare it with URL-Phish's ROR/PhishTank sources; if overlap remains unclear, add a third external dataset.
- Keep external data for final testing. If selecting a different decision threshold, choose it on training/validation data only, never by optimizing this reported test.
- Add a related-work section using sources you have personally checked, and cite the original datasets and feature/model methods.
- Ask a supervisor, librarian, or venue contact to confirm attribution and reuse terms for both datasets and their upstream sources. This is research guidance, not legal advice.
- Reproduce the experiment from the documented commands and hashes, then have someone else check the split, metrics, and claims before submission.

## Project references to complete

- PhiUSIIL: Prasad and Chandra, [UCI dataset page](https://archive.ics.uci.edu/dataset/967/phiusiil%2Bphishing%2Burl%2Bdataset), dataset DOI/paper DOI `10.1016/j.cose.2023.103545`. Verify the original full paper for the exact labeling procedure before submission.
- DeepURLBench: Schvartzman et al., [*A New Dataset and Methodology for Malicious URL Classification*](https://arxiv.org/abs/2501.00356); cite the pinned repository revision in [`dataset_audit_deepurlbench.md`](dataset_audit_deepurlbench.md).
- URL-Phish: Dam Minh and Tran Cong, [*A feature-engineered dataset of benign and phishing URLs for machine learning and large language models evaluation*](https://doi.org/10.1016/j.dib.2025.112162), plus the version-2 dataset record [doi:10.17632/65z9twcx3r.2](https://data.mendeley.com/datasets/65z9twcx3r/2), audited in [`dataset_audit_url_phish.md`](dataset_audit_url_phish.md).
- Related work on URL phishing detection and dataset/domain shift: add only papers you have read and verified.
