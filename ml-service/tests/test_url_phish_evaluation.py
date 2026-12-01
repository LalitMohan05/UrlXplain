import pandas as pd
import tldextract

from app.evaluate_external import _canonical_url
from app.evaluate_url_phish import _domain_bootstrap_f1_difference, _sample_unseen_domains


def test_url_phish_sample_is_deterministic_and_domain_disjoint():
    rows = []
    for index in range(120):
        rows.append({"url": f"https://safe{index}.com/page", "label": 0})
        rows.append({"url": f"http://phish{index}.net/login", "label": 1})
    rows.extend([
        {"url": "https://shared.example.org/benign", "label": 0},
        {"url": "https://shared.example.org/phish", "label": 1},
    ])
    train_urls = {_canonical_url("https://safe1.com/page")}
    train_domains = {"safe0.com", "safe1.com", "phish0.net"}
    extractor = tldextract.TLDExtract(suffix_list_urls=())

    first, first_audit = _sample_unseen_domains(
        pd.DataFrame(rows), train_urls, train_domains, extractor, sample_size=500, seed=19,
    )
    second, _ = _sample_unseen_domains(
        pd.DataFrame(rows), train_urls, train_domains, extractor, sample_size=500, seed=19,
    )

    assert first.equals(second)
    assert len(first) == 238
    assert first["registered_domain"].nunique() == 238
    assert not set(first["registered_domain"]) & train_domains
    assert set(first["label"]) == {0, 1}
    assert first_audit["exact_canonical_url_overlap_rows"] == 1
    assert first_audit["training_domain_overlap_rows"] == 3
    assert first_audit["selected_mixed_label_domains_before_url_selection"] == 1


def test_paired_domain_bootstrap_compares_against_always_phishing():
    actual = [1] * 50 + [0] * 50
    probabilities = [0.9] * 50 + [0.1] * 50

    interval = _domain_bootstrap_f1_difference(actual, probabilities, repetitions=500, seed=8)

    assert len(interval) == 2
    assert 0 < interval[0] <= interval[1]


def test_url_phish_sampler_removes_conflicting_canonical_labels():
    rows = []
    for index in range(110):
        rows.append({"url": f"https://safe{index}.com/page", "label": 0})
        rows.append({"url": f"https://phish{index}.net/login", "label": 1})
    rows.extend([
        {"url": "https://www.conflict.example.org/path", "label": 0},
        {"url": "https://conflict.example.org/path", "label": 1},
    ])
    extractor = tldextract.TLDExtract(suffix_list_urls=())

    sample, audit = _sample_unseen_domains(
        pd.DataFrame(rows), set(), set(), extractor, sample_size=220, seed=21,
    )

    assert len(sample) == 220
    assert audit["conflicting_canonical_urls_removed"] == 1
    assert "conflict.example.org" not in set(sample["registered_domain"])
