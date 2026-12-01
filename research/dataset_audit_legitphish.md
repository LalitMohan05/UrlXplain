# External dataset audit: LegitPhish

## Candidate source

- Dataset: LegitPhish, version 2, Mendeley Data DOI [10.17632/hx4m73v2sf.2](https://doi.org/10.17632/hx4m73v2sf.2)
- Dataset paper: Potpelwar et al., *LegitPhish: A large-scale annotated dataset for URL-based phishing detection*, *Data in Brief* 63 (2025), 111972, [doi:10.1016/j.dib.2025.111972](https://doi.org/10.1016/j.dib.2025.111972).
- The repository lists CC BY 4.0. Cite both the dataset and paper if it is discussed or used.
- Local file audited: `data/external/LegitPhish Dataset/url_features_extracted1.csv` (not tracked by Git).

## Read-only audit

No URLs were opened, resolved, or contacted. The CSV has 101,219 rows and 18 columns, including raw `URL` and `ClassLabel`. There are no missing URL values, but one missing class label. The source-reported class counts are 63,678 phishing (`0`) and 37,540 legitimate (`1`), which sum to 101,218; this matches the number of rows with a label. There are 346 repeated raw-URL rows and 100,872 distinct raw URLs after excluding the unlabeled row and deduplicating by raw URL. No repeated raw URL had conflicting labels.

The external URLs were compared with the local PhiUSIIL corpus using a consistent URL normalization for the audit (add `http://` when no scheme is present, lowercase scheme and host, remove a leading `www.`, use `/` for an empty path, and preserve path, query, and fragment). This is an overlap audit, not model evaluation.

- **Exact/canonical URL overlap:** 36,945 distinct LegitPhish URLs matched a distinct PhiUSIIL URL. The matched records were all legitimate (`1`) and their labels agreed with PhiUSIIL. This represents approximately **98.9% of LegitPhish's distinct legitimate URLs**.
- **Registered-domain overlap:** among distinct raw URLs, 36,436 of 36,556 legitimate eTLD+1 domains occurred in PhiUSIIL; 37,105 of 37,380 legitimate URL records were on those shared domains. For phishing, 99 of 26,252 eTLD+1 domains and 1,010 of 63,492 distinct URL records shared a domain with PhiUSIIL.

## Decision

**Do not use this file as the paper's independent external test set.** Its legitimate class is almost entirely duplicated at the URL level, and nearly all of its legitimate domains also occur in the training corpus. Removing overlapping URLs would leave a very small and domain-biased legitimate class; removing every overlapping domain would leave only about 275 distinct legitimate URL records against more than 62,000 phishing URL records. Either choice would make the resulting test distribution unsuitable for the intended generalization claim.

The dataset paper describes using UCI among its phishing-source repositories. That may explain the substantial overlap, but the audit does not establish the precise provenance of every duplicated record. This finding is a useful warning: an external dataset's separate DOI does not by itself guarantee independent examples.

## Candidate for the next audit

DeepURLBench is a more promising candidate to inspect because it provides raw URLs, labels (`benign`, `phishing`, and `malware`), and `first_seen` timestamps. Its authors describe multi-vendor threat-intelligence labeling and temporal evaluation. The Hugging Face copy is about 40.2 million rows / 2.04 GB and is licensed CC BY-NC 4.0, so it is much larger and more restrictive than the current dataset. A possible study subset would compare only `phishing` with `benign`, retain a time-based holdout, recompute UrlXplain's URL-only features, and first audit overlap with PhiUSIIL. Do not mix the `malware` class into a phishing-only claim without changing the research question.

Sources:

- [DeepURLBench dataset card](https://huggingface.co/datasets/DeepInstinct/DeepURLBench)
- Schvartzman et al., *A New Dataset and Methodology for Malicious URL Classification*, [arXiv:2501.00356](https://arxiv.org/abs/2501.00356)
