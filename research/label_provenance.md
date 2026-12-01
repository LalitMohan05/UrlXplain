# Label-provenance audit: PhiUSIIL and DeepURLBench

## Why this matters

The external evaluation compares labels from two independently constructed datasets. A classifier can be marked wrong because its prediction is incorrect, but also because the datasets use different collection or labeling procedures. We therefore describe the label sources and avoid treating either dataset as perfect ground truth.

## PhiUSIIL

The [UCI dataset page](https://archive.ics.uci.edu/dataset/967/phiusiil%2Bphishing%2Burl%2Bdataset) specifies the class mapping: `1 = legitimate` and `0 = phishing`. It describes 235,795 records as URLs and their corresponding webpages. The abstract of Prasad and Chandra's [PhiUSIIL paper](https://doi.org/10.1016/j.cose.2023.103545), supplied for this audit, says the authors extract URL features, download webpages to extract HTML features, and derive additional features; it reports 134,850 legitimate and 100,945 phishing URLs. The UCI record lists CC BY 4.0 for the dataset.

**What remains unresolved:** neither the accessible UCI summary nor the abstract explains the exact source/evidence or per-URL verification rule used to assign the legitimate/phishing labels. This is a documentation gap in our audit, not proof that the labels are incorrect. Our models use only the raw URL and recomputed URL features; they do not reproduce PhiUSIIL's downloaded-page/HTML feature pipeline. Before submission, cite the original paper and state that its label-assignment rule could not be confirmed from the accessible material unless the full text becomes available.

## DeepURLBench

The [DeepURLBench paper](https://arxiv.org/abs/2501.00356) describes URLs gathered from public allow-lists and deny-lists during 2020–2023 and labels derived from VirusTotal vendor verdicts. In the authors' described process:

- They examine vendor verdict tags and focus on non-safe verdicts, excluding an ambiguous `suspicious` category.
- A high-confidence calibration set consists of candidates with at least nine matching non-safe detections.
- Vendor quality is assessed using detection rate and coverage against that calibration set. The paper calls vendors high quality when detection rate exceeds 90% and coverage is at least 10% on the calibration set.
- A URL is labeled phishing or malware only when at least two high-quality vendors unanimously give non-safe verdicts and the summed vendor-quality score exceeds 2.5.
- A URL not flagged as malicious by any selected high-quality vendor is labeled benign.
- The authors exclude URLs first seen within two months before collection to allow time for reputation information to accumulate; `first_seen` is described as a proxy for when a URL appeared online.

These are the authors' labeling rules as reported in their paper, not labels independently checked by UrlXplain. In particular, `benign` should be read as “not flagged by the selected vendors under this procedure,” not as a guarantee that the URL was harmless. DeepURLBench is listed as CC BY-NC 4.0; see [`dataset_audit_deepurlbench.md`](dataset_audit_deepurlbench.md) for the pinned data revision, safe-handling notes, and sample audit.

## URL-Phish version 2

The URL-Phish version-2 record lists 100,000 benign-labeled URLs derived from Research Organization Registry (ROR) data and 16,600 phishing-labeled URLs sourced from PhishTank. The dataset paper describes the benign sources as trusted organizations/domains and reports PhishTank collection from November 2024 through September 2025. The downloaded CSV contains no per-URL timestamp or evidence of individual label adjudication. We therefore treat these as source-assigned labels; the ROR origin is not itself proof that every URL was harmless, and PhishTank-derived labels are not independently re-adjudicated by UrlXplain. The audited version, hash, and overlap results are in [`dataset_audit_url_phish.md`](dataset_audit_url_phish.md).

The Mendeley record lists CC BY 4.0 for the compiled dataset. The article's cited upstream sources (ROR and PhishTank) may have their own reuse terms, which should be checked separately before publication or redistribution.

## What this means for our comparison

The three sources do not have demonstrably identical label definitions. DeepURLBench uses multi-vendor reputation evidence and explicit thresholds; URL-Phish uses ROR-derived benign URLs and PhishTank-sourced phishing reports; the exact PhiUSIIL label-assignment evidence remains to be confirmed from its full source paper. Therefore, external results measure agreement of the trained PhiUSIIL models with labels supplied by each external dataset. Differences may reflect URL populations, collection time, features, and label procedures; these experiments do not isolate one cause. Exact URL and eTLD+1 overlap was removed against PhiUSIIL for the external test samples, but this does not establish fully independent upstream feeds.

Do not describe either dataset's labels as independently verified ground truth by this project. Keep the claims scoped to these benchmark labels and this sampled evaluation.

## Sources checked

- UCI Machine Learning Repository, [PhiUSIIL Phishing URL (Website)](https://archive.ics.uci.edu/dataset/967/phiusiil%2Bphishing%2Burl%2Bdataset), accessed for the class mapping, dataset summary, citation, and license.
- Prasad and Chandra, [*PhiUSIIL: A diverse security profile empowered phishing URL detection framework based on similarity index and incremental learning*](https://doi.org/10.1016/j.cose.2023.103545), abstract supplied for this audit; it confirms the dataset counts and page-feature extraction approach but does not state the exact per-URL label-verification rule.
- Schvartzman et al., [*A New Dataset and Methodology for Malicious URL Classification*](https://arxiv.org/abs/2501.00356), sections 3.1–3.3 and 3.6, accessed for DeepURLBench source, vendor-label heuristic, and timestamp notes.
- DeepURLBench dataset card and repository, linked from [`dataset_audit_deepurlbench.md`](dataset_audit_deepurlbench.md), for data schema, revision, and license.
- Dam Minh and Tran Cong, [*A feature-engineered dataset of benign and phishing URLs for machine learning and large language models evaluation*](https://doi.org/10.1016/j.dib.2025.112162), and [URL-Phish version 2 Mendeley record](https://data.mendeley.com/datasets/65z9twcx3r/2), for ROR/PhishTank sources and the dataset license.
