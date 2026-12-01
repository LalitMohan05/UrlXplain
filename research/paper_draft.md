# Beyond Random Splits: Evaluating Phishing URL Detection on Unseen Domains and External Data

> **Working draft.** This is a starting point for a student paper, not a submission-ready manuscript. Verify dataset citations, label provenance, venue requirements, and all results before submitting. DeepURLBench is listed as CC BY-NC 4.0; this draft is for non-commercial research, and the raw dataset is not redistributed.

## Research question

How well do URL-only phishing classifiers trained on PhiUSIIL perform on URLs from registered domains absent from the training data, compared with their within-dataset cross-validation performance?

## Results (draft)

### Within-dataset evaluation

In repeated five-fold evaluation on PhiUSIIL, the three classifiers achieved pooled out-of-fold F1 scores between 0.9669 and 0.9781 under random stratified splits, and between 0.9647 and 0.9746 when folds were grouped by registered domain. These results show that the models fit this dataset well under both tested split protocols. They do not, by themselves, establish performance on URLs collected from a different source or at a later time. Full methods and fold results are documented in [`experiment_protocol.md`](experiment_protocol.md).

### External evaluation on DeepURLBench

We evaluated the three fixed classifiers on a deterministic sample from DeepURLBench after fitting each model on all 235,795 PhiUSIIL rows. We used the dataset's benign and phishing labels and excluded malware. The final test set contained 5,806 URLs from 5,806 registered domains (4,186 benign and 1,620 phishing). Exact/canonical URL overlaps and registered domains present in PhiUSIIL were excluded, and the decision threshold was fixed at 0.5 before external scoring.

| Model | Precision | Recall | F1 (95% domain-bootstrap interval) | ROC-AUC | Brier score |
|---|---:|---:|---:|---:|---:|
| Logistic Regression | 0.2870 | 0.9025 | 0.4355 [0.4209, 0.4506] | 0.5357 | 0.6425 |
| Random Forest | 0.2851 | 0.8969 | 0.4327 [0.4177, 0.4478] | 0.5664 | 0.6395 |
| XGBoost | 0.2847 | 0.8938 | 0.4319 [0.4170, 0.4469] | 0.6022 | 0.6486 |
| Always predict phishing | 0.2790 | 1.0000 | 0.4363 | 0.5000 | 0.7210 |

At the fixed threshold, the trained models labeled approximately 87.6%–87.8% of this sample as phishing, although 27.9% of it carried the phishing label. Their F1 scores were at or slightly below the always-phishing baseline, and their ROC-AUC scores ranged from 0.5357 to 0.6022. Thus, the high within-PhiUSIIL cross-validation scores did not transfer to this external sample. This is evidence of poor transfer in the tested setting, not a measurement of live-web accuracy or proof that domain shift alone caused the degradation.

The 95% F1 intervals are percentile bootstrap intervals resampling registered domains. They are conditional on this one selected sample and the fitted models; they do not capture uncertainty from dataset choice, label generation, or refitting the training process. See [`dataset_audit_deepurlbench.md`](dataset_audit_deepurlbench.md) and [`results/deepurlbench_external_evaluation.json`](results/deepurlbench_external_evaluation.json) for the sampling audit and full metrics.

## Discussion (draft)

The large gap between within-dataset cross-validation and external performance cautions against treating a random or domain-disjoint split from one dataset as sufficient evidence of generalization. Even a model that performs well on held-out examples from its training source may behave very differently when URL populations, collection methods, or labeling practices change. The poor external ranking and the models' high rate of phishing predictions are consistent with a substantial source/distribution mismatch in this experiment. Because the datasets differ in more than domain identity, the experiment cannot attribute the performance change to one cause.

The practical takeaway is not that these models are useless in every setting, nor that the hybrid UrlXplain application has these exact metrics. This evaluation isolates the three URL-feature classifiers; it does not evaluate Google Safe Browsing, local blocklists, trusted-host rules, user behavior, or the complete application workflow. Rather, the result shows why external, carefully audited evaluation is necessary before making claims about deployment quality.

## Limitations (draft)

1. **One external source and one fixed sample.** This evaluation uses a single deterministic sample from DeepURLBench. It should be repeated on at least one additional dataset whose examples and source are independently audited.
2. **The sample's class balance is constructed, not a deployment estimate.** Sampling began with 5,000 rows per class, then URL/domain overlap removal, one-URL-per-domain selection, and conflicting-label removal changed the final test prevalence to 27.9% phishing. Precision, F1, and accuracy depend on prevalence; these values must not be interpreted as expected operational rates.
3. **Source and label differences are confounded.** DeepURLBench and PhiUSIIL are distinct datasets, but this does not isolate domain shift from differences in collection, time, URL composition, or label-generation procedures. DeepURLBench's paper describes labels based on VirusTotal vendor verdicts and quality thresholds; its `benign` label means no selected high-quality vendor flagged the URL under that procedure, not independently confirmed harmlessness. The UCI PhiUSIIL summary confirms the binary label meanings but does not specify the exact per-URL source/verification rule. Until the full PhiUSIIL paper is checked, the two datasets' ground-truth procedures cannot be assumed equivalent. UrlXplain did not independently verify either dataset's labels.
4. **Not a future-only temporal test.** DeepURLBench `first_seen` dates span 2011-08-11 to 2023-03-06, but PhiUSIIL does not provide corresponding per-row timestamps for this experiment. The test therefore cannot support a claim about future-only detection.
5. **Uncertainty is conditional.** The domain bootstrap captures variation across the sampled test domains, conditional on the fixed sample and fitted models. It does not account for training-set sampling, model refitting, dataset-source uncertainty, or uncertainty in ground-truth labels.
6. **Fixed threshold and model scope.** The threshold was fixed at 0.5 and was not tuned on the external test. The result covers three URL-feature classifiers, not Google Safe Browsing or the complete hybrid service. A future operating threshold must be selected using a separate validation set and then evaluated once on a held-out test set.
7. **License and reproducibility constraints.** The DeepURLBench card lists CC BY-NC 4.0. Cite the source, do not redistribute the raw file, and confirm compatibility with the intended venue or supervisor before publication. The downloaded source file is ignored by Git; reproduction requires authorized access to the same data and the documented version/hash.

## What to do before calling this paper finished

- Obtain and read the full PhiUSIIL source paper; verify its exact URL collection and label-assignment procedure. The accessible UCI summary does not supply that level of detail. The currently verified comparison is recorded in [`label_provenance.md`](label_provenance.md).
- Treat DeepURLBench's labels as the authors' VirusTotal-based heuristic labels, not perfect ground truth. Do not infer more than the sources state.
- Audit and evaluate a second independently sourced dataset; publish its inclusion/exclusion rules before looking at model results where practical.
- Keep external data for final testing. If selecting a different decision threshold, choose it on training/validation data only, never by optimizing this reported test.
- Add a related-work section using sources you have personally checked, and cite the original datasets and feature/model methods.
- Ask a supervisor, librarian, or venue contact to confirm citation and non-commercial license compatibility. This is research guidance, not legal advice.
- Reproduce the experiment from the documented commands and hashes, then have someone else check the split, metrics, and claims before submission.

## Project references to complete

- PhiUSIIL: Prasad and Chandra, [UCI dataset page](https://archive.ics.uci.edu/dataset/967/phiusiil%2Bphishing%2Burl%2Bdataset), dataset DOI/paper DOI `10.1016/j.cose.2023.103545`. Verify the original full paper for the exact labeling procedure before submission.
- DeepURLBench: Schvartzman et al., [*A New Dataset and Methodology for Malicious URL Classification*](https://arxiv.org/abs/2501.00356); cite the dataset repository and its pinned revision as recorded in [`dataset_audit_deepurlbench.md`](dataset_audit_deepurlbench.md).
- Related work on URL phishing detection and dataset/domain shift: add only papers you have read and verified.
