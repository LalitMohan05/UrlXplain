import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression

from app import evaluate as evaluate_module
from app.evaluate import _domain_clustered_f1_intervals, cross_dataset_report, run_research_evaluation
from app.features import FEATURE_NAMES, extract_features
from app.train import load_dataset


def test_raw_url_training_mode_reuses_live_feature_extractor(tmp_path):
    urls = [
        "https://www.wikipedia.org/",
        "http://secure-login.example.xyz/verify?token=123",
        "https://docs.python.org/3/",
        "http://192.0.2.10/account?verify=1",
    ]
    path = tmp_path / "raw_urls.csv"
    pd.DataFrame({"URL": urls, "label": [1, 0, 1, 0]}).to_csv(path, index=False)

    features, labels, mode = load_dataset(path)

    assert mode == "raw URL column: URL"
    assert list(features.columns) == FEATURE_NAMES
    assert labels.tolist() == [1, 0, 1, 0]
    assert features.iloc[0].to_dict() == extract_features(urls[0])


def test_phiusiil_numeric_fallback_maps_only_url_features(tmp_path):
    path = tmp_path / "phi_numeric.csv"
    pd.DataFrame({
        "URLLength": [48, 77, 39, 83],
        "DomainLength": [14, 28, 12, 31],
        "TLDLength": [3, 4, 3, 6],
        "IsHTTPS": [1, 0, 1, 0],
        "NoOfSubDomain": [1, 2, 1, 3],
        "NoOfDotsInURL": [2, 3, 2, 4],
        "NoOfDegitsInURL": [0, 5, 1, 8],
        "IsDomainIP": [0, 0, 0, 1],
        "label": [1, 0, 1, 0],
        "LineOfCode": [200, 900, 300, 1200],
    }).to_csv(path, index=False)

    features, labels, mode = load_dataset(path)

    assert mode == "PhiUSIIL numeric URL-only subset mapped to shared schema"
    assert list(features.columns) == FEATURE_NAMES
    assert labels.tolist() == [1, 0, 1, 0]
    assert features["url_length"].tolist() == [48.0, 77.0, 39.0, 83.0]
    assert features["has_ip_address"].tolist() == [0.0, 0.0, 0.0, 1.0]
    assert (features["path_length"] == 0).all()
    assert "LineOfCode" not in features.columns


def test_sample_size_preserves_both_classes(tmp_path):
    urls = [f"https://site{i}.example.com/path/{i}" for i in range(50)]
    labels = [1] * 25 + [0] * 25
    path = tmp_path / "sampled.csv"
    pd.DataFrame({"URL": urls, "label": labels}).to_csv(path, index=False)

    features, sampled_labels, _ = load_dataset(path, sample_size=20)

    assert len(features) == 20
    assert sampled_labels.value_counts().to_dict() == {0: 10, 1: 10}


def test_research_evaluation_groups_registered_domains_without_leakage(tmp_path, monkeypatch):
    urls = []
    labels = []
    for index in range(12):
        urls.extend([f"https://safe{index}.com/", f"https://www.safe{index}.com/profile/{index}"])
        labels.extend([1, 1])
        urls.extend([f"http://login.bad{index}.net/verify?token={index}", f"http://www.bad{index}.net/account/{index}"])
        labels.extend([0, 0])
    dataset = tmp_path / "grouped.csv"
    pd.DataFrame({"URL": urls, "label": labels}).to_csv(dataset, index=False)
    monkeypatch.setattr(evaluate_module, "build_models", lambda: {"Logistic Regression": LogisticRegression(max_iter=300)})

    output = tmp_path / "research_report.json"
    report = run_research_evaluation(dataset, folds=3, output=output, repeats=2)

    assert report["registered_domains"] == 24
    assert report["repeats"] == 2
    assert report["class_counts"] == {"legitimate": 24, "phishing": 24}
    assert report["grouping_method"].startswith("eTLD+1")
    assert len(report["dataset_sha256"]) == 64
    assert report["software_versions"]["tldextract"] != "not installed"
    random_folds = report["random_stratified"]["Logistic Regression"]["folds"]
    assert any(fold["overlap_registered_domains"] > 0 for fold in random_folds)
    grouped = report["registered_domain_disjoint"]["Logistic Regression"]
    assert len(grouped["folds"]) == 6
    assert all(fold["overlap_registered_domains"] == 0 for fold in grouped["folds"])
    assert sum(fold["test_rows"] for fold in grouped["folds"]) == 2 * len(urls)
    assert "brier_score" in grouped["pooled_oof"]
    assert output.exists()


def test_domain_bootstrap_resamples_domains_and_returns_paired_f1_intervals():
    actual = [1, 1, 0, 0]
    actual_by_seed = [(42, actual), (43, actual)]
    groups = ["good-a", "good-b", "bad-a", "bad-b"]
    random_scores = {42: {"model": [0.8, 0.7, 0.2, 0.3]}, 43: {"model": [0.8, 0.7, 0.2, 0.3]}}
    grouped_scores = {42: {"model": [0.4, 0.6, 0.7, 0.2]}, 43: {"model": [0.4, 0.6, 0.7, 0.2]}}

    report = _domain_clustered_f1_intervals(
        actual_by_seed, groups, random_scores, grouped_scores, ["model"], repetitions=200, seed=19
    )
    model_report = report["models"]["model"]

    assert report["unit"] == "registered domain (eTLD+1)"
    assert model_report["bootstrap_point_estimates"] == {
        "random_f1": 1.0,
        "registered_domain_disjoint_f1": 0.5,
        "difference": -0.5,
    }
    assert model_report["domain_disjoint_minus_random_f1_ci95"][0] <= model_report["domain_disjoint_minus_random_f1_ci95"][1]


def test_external_cross_dataset_report_compares_all_models(tmp_path):
    train_urls = [
        "https://good.example.org/home",
        "https://docs.example.com/about",
        "http://secure-login.bad.xyz/verify?token=123",
        "http://192.0.2.5/account?verify=1",
    ]
    train_labels = [1, 1, 0, 0]
    train_features = pd.DataFrame(
        [extract_features(url) for url in train_urls], columns=FEATURE_NAMES
    )
    model = RandomForestClassifier(n_estimators=5, random_state=7).fit(
        train_features, train_labels
    )

    external_path = tmp_path / "external.csv"
    pd.DataFrame({"url": train_urls, "label": train_labels}).to_csv(
        external_path, index=False
    )
    report = cross_dataset_report(
        {"models": {"Random Forest": model}}, external_path
    )

    assert report["rows"] == 4
    assert report["source_mode"] == "raw URL column: url"
    metrics = report["models"]["Random Forest"]
    assert {"accuracy", "precision", "recall", "f1", "roc_auc", "confusion_matrix"} <= set(metrics)
    assert set(metrics["confusion_matrix"]) == {"tp", "fp", "tn", "fn"}
