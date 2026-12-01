import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
import tldextract

from app.evaluate_external import (
    _build_domain_disjoint_test,
    _canonical_url,
    _stratified_url_sample,
)


def test_deepurlbench_sample_is_deterministic_and_domain_disjoint(tmp_path):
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
    rows.append({"url": "http://malware.example.org/file", "label": "malware", "first_seen": pd.Timestamp("2022-01-01")})
    parquet_path = tmp_path / "deepurlbench.parquet"
    pq.write_table(pa.Table.from_pandas(pd.DataFrame(rows), preserve_index=False), parquet_path)

    first_sample, total_rows = _stratified_url_sample(parquet_path, sample_per_class=120, seed=11)
    second_sample, _ = _stratified_url_sample(parquet_path, sample_per_class=120, seed=11)

    assert total_rows == 241
    assert len(first_sample["benign"]["urls"]) == 120
    assert len(first_sample["phishing"]["urls"]) == 120
    assert first_sample["benign"]["urls"] == second_sample["benign"]["urls"]
    assert first_sample["phishing"]["urls"] == second_sample["phishing"]["urls"]

    train_urls = {_canonical_url("https://safe1.com/")}
    train_domains = {"safe0.com", "phish0.net"}
    extractor = tldextract.TLDExtract(suffix_list_urls=())
    test, audit = _build_domain_disjoint_test(first_sample, train_urls, train_domains, extractor)

    assert audit["by_label"]["benign"]["exact_url_overlap_rows"] == 1
    assert audit["by_label"]["benign"]["training_domain_overlap_rows"] == 1
    assert audit["by_label"]["phishing"]["training_domain_overlap_rows"] == 1
    assert test["label"].value_counts().to_dict() == {"benign": 118, "phishing": 119}
    assert test["registered_domain"].nunique() == len(test)
    assert not set(test["registered_domain"]) & train_domains


def test_domain_bootstrap_uses_registered_domains():
    import numpy as np

    from app.evaluate_external import _domain_bootstrap_f1

    interval = _domain_bootstrap_f1(
        np.array([1, 1, 0, 0]),
        np.array([0.8, 0.7, 0.2, 0.3]),
        ["a.com", "b.com", "c.net", "d.net"],
        repetitions=200,
        seed=4,
    )

    assert len(interval) == 2
    assert interval[0] <= interval[1]
    assert all(0.0 <= bound <= 1.0 for bound in interval)
