import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
import tldextract

from app.evaluate_external import (
    _build_domain_disjoint_test,
    _canonical_url,
    _domain_bootstrap_f1,
    _one_url_per_domain_indices,
    _uniform_url_sample,
)


def test_uniform_url_sample_is_deterministic_and_excludes_malware(tmp_path):
    rows = []
    for index in range(120):
        rows.append({
            "url": f"https://safe{index}.com/",
            "label": "benign",
            "first_seen": pd.Timestamp("2022-01-01") + pd.Timedelta(days=index),
        })
        rows.append({
            "url": f"http://phish{index}.net/login/{index}",
            "label": "phishing",
            "first_seen": pd.Timestamp("2022-01-01") + pd.Timedelta(days=index),
        })
    rows.extend([
        {"url": "https://shared.example.com/benign", "label": "benign", "first_seen": pd.Timestamp("2022-03-01")},
        {"url": "https://shared.example.com/login", "label": "phishing", "first_seen": pd.Timestamp("2022-03-02")},
        {"url": "http://malware.example.org/file", "label": "malware", "first_seen": pd.Timestamp("2022-01-01")},
    ])
    parquet_path = tmp_path / "deepurlbench.parquet"
    pq.write_table(pa.Table.from_pandas(pd.DataFrame(rows), preserve_index=False), parquet_path)

    first_sample, total_rows = _uniform_url_sample(parquet_path, sample_size=80, seed=11)
    second_sample, _ = _uniform_url_sample(parquet_path, sample_size=80, seed=11)
    all_rows, _ = _uniform_url_sample(parquet_path, sample_size=242, seed=11)

    assert total_rows == 243
    assert len(first_sample["urls"]) == 80
    assert first_sample == second_sample
    assert set(first_sample["labels"]) == {"benign", "phishing"}
    assert len(all_rows["urls"]) == 242
    assert "malware" not in all_rows["labels"]

    train_urls = {_canonical_url("https://safe1.com/")}
    train_domains = {"safe0.com", "phish0.net"}
    extractor = tldextract.TLDExtract(suffix_list_urls=())
    test, audit = _build_domain_disjoint_test(all_rows, train_urls, train_domains, extractor)

    assert audit["by_label"]["benign"]["exact_url_overlap_rows"] == 1
    assert audit["by_label"]["benign"]["training_domain_overlap_rows"] == 1
    assert audit["by_label"]["phishing"]["training_domain_overlap_rows"] == 1
    assert audit["domains_with_both_labels_retained"] == 1
    assert audit["canonical_urls_with_both_labels_removed"] == 0
    assert test["label"].value_counts().to_dict() == {"benign": 119, "phishing": 120}
    assert test["registered_domain"].nunique() == 238
    assert not set(test["registered_domain"]) & train_domains


def test_one_url_per_domain_selection_is_deterministic():
    domains = np.array(["a.com", "a.com", "b.com", "c.net", "c.net"])

    first = _one_url_per_domain_indices(domains, seed=7)
    second = _one_url_per_domain_indices(domains, seed=7)

    assert first.tolist() == second.tolist()
    assert len(first) == 3
    assert len(set(domains[first])) == 3


def test_domain_bootstrap_uses_registered_domains():

    interval = _domain_bootstrap_f1(
        np.array([1, 1, 1, 0, 0]),
        np.array([0.8, 0.6, 0.7, 0.2, 0.3]),
        ["a.com", "a.com", "b.com", "c.net", "c.net"],
        repetitions=200,
        seed=4,
    )

    assert len(interval) == 2
    assert interval[0] <= interval[1]
    assert all(0.0 <= bound <= 1.0 for bound in interval)
