# Label-provenance audit: PhiUSIIL and DeepURLBench

## Why this matters

The external evaluation compares labels from two independently constructed datasets. A classifier can be marked wrong because its prediction is incorrect, but also because the datasets use different collection or labeling procedures. We therefore describe the label sources and avoid treating either dataset as perfect ground truth.

## PhiUSIIL

The [UCI dataset page](https://archive.ics.uci.edu/dataset/967/phiusiil%2Bphishing%2Burl%2Bdataset) specifies the class mapping: `1 = legitimate` and `0 = phishing`. It describes 235,795 records as URLs and their corresponding webpages; its overview says URL and webpage-source features were extracted. The UCI record cites Prasad and Chandra's PhiUSIIL paper, [DOI 10.1016/j.cose.2023.103545](https://doi.org/10.1016/j.cose.2023.103545), and lists CC BY 4.0 for the dataset.

**What remains unresolved:** the accessible UCI summary and paper abstract do not state the exact evidence/source or per-URL verification rule used to assign the legitimate/phishing labels. We have not verified those details from the full paper. This is a documentation gap in our current audit, not proof that the labels are incorrect. Before submission, obtain and read the full source paper (for example through a library) and either document the rule or clearly state that the accessible source did not establish it.

## DeepURLBench

The [DeepURLBench paper](https://arxiv.org/abs/2501.00356) describes URLs gathered from public allow-lists and deny-lists during 2020–2023 and labels derived from VirusTotal vendor verdicts. In the authors' described process:

- They examine vendor verdict tags and focus on non-safe verdicts, excluding an ambiguous `suspicious` category.
- A high-confidence calibration set consists of candidates with at least nine matching non-safe detections.
- Vendor quality is assessed using detection rate and coverage against that calibration set. The paper calls vendors high quality when detection rate exceeds 90% and coverage is at least 10% on the calibration set.
- A URL is labeled phishing or malware only when at least two high-quality vendors unanimously give non-safe verdicts and the summed vendor-quality score exceeds 2.5.
- A URL not flagged as malicious by any selected high-quality vendor is labeled benign.
- The authors exclude URLs first seen within two months before collection to allow time for reputation information to accumulate; `first_seen` is described as a proxy for when a URL appeared online.

These are the authors' labeling rules as reported in their paper, not labels independently checked by UrlXplain. In particular, `benign` should be read as “not flagged by the selected vendors under this procedure,” not as a guarantee that the URL was harmless. DeepURLBench is listed as CC BY-NC 4.0; see [`dataset_audit_deepurlbench.md`](dataset_audit_deepurlbench.md) for the pinned data revision, safe-handling notes, and sample audit.

## What this means for our comparison

The datasets do not have demonstrably identical label definitions. DeepURLBench uses multi-vendor reputation evidence and explicit thresholds; the exact PhiUSIIL label-assignment evidence remains to be confirmed from its full source paper. Therefore, our external results measure agreement of the trained PhiUSIIL models with the labels supplied in this DeepURLBench sample. The observed degradation may reflect differences in URL populations, collection time, feature/label distributions, and label procedures; this experiment does not isolate one cause.

Do not describe either dataset's labels as independently verified ground truth by this project. Keep the claims scoped to these benchmark labels and this sampled evaluation.

## Sources checked

- UCI Machine Learning Repository, [PhiUSIIL Phishing URL (Website)](https://archive.ics.uci.edu/dataset/967/phiusiil%2Bphishing%2Burl%2Bdataset), accessed for the class mapping, dataset summary, citation, and license.
- Prasad and Chandra, [*PhiUSIIL: A diverse security profile empowered phishing URL detection framework based on similarity index and incremental learning*](https://doi.org/10.1016/j.cose.2023.103545). Full-text label-provenance details still need verification.
- Schvartzman et al., [*A New Dataset and Methodology for Malicious URL Classification*](https://arxiv.org/abs/2501.00356), sections 3.1–3.3 and 3.6, accessed for DeepURLBench source, vendor-label heuristic, and timestamp notes.
- DeepURLBench dataset card and repository, linked from [`dataset_audit_deepurlbench.md`](dataset_audit_deepurlbench.md), for data schema, revision, and license.
