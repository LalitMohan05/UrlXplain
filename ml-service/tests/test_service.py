from fastapi.testclient import TestClient
from app.features import extract_features, FEATURE_NAMES, trusted_host
from app.evaluate import perturb_url
from app import explain as explain_module
from app import main as main_module
from app import reputation as reputation_module

from app.main import app

def test_feature_extraction_shape_and_determinism():
    f=extract_features("https://secure.example.com/login?account=1")
    assert list(f)==FEATURE_NAMES and f==extract_features("https://secure.example.com/login?account=1")
    assert f["is_https"]==1 and f["has_suspicious_tokens"]==1

def test_www_prefix_and_optional_root_slash_do_not_change_features():
    assert extract_features("https://github.com/") == extract_features("https://www.github.com")
    assert extract_features("https://www.github.com@evil.example/") != extract_features("https://github.com@evil.example/")


def test_trusted_host_matches_exact_domain_only(monkeypatch):
    monkeypatch.delenv("URLXPLAIN_TRUSTED_DOMAINS", raising=False)
    assert trusted_host("https://leetcode.com/u/alice/") == "leetcode.com"
    assert trusted_host("https://www.leetcode.com/u/alice/") == "leetcode.com"
    assert trusted_host("https://leetcode.com.evil.example/") is None
    assert trusted_host("https://leetcode.com:8443/") is None
    assert trusted_host("http://leetcode.com/") is None
    assert trusted_host("https://user@leetcode.com/") is None


def test_tree_fallback_explanations_have_signed_local_impacts(monkeypatch):
    class SimpleTreeModel:
        classes_ = [0, 1]
        feature_importances_ = [1.0] * len(FEATURE_NAMES)

        def predict_proba(self, rows):
            result = []
            for row in rows:
                phishing_probability = max(0.0, min(float(row[0]) / 100.0, 1.0))
                result.append([phishing_probability, 1.0 - phishing_probability])
            return result

    def fail_tree_explainer(_model):
        raise RuntimeError("force local fallback")

    monkeypatch.setattr(explain_module, "_tree_explainer", fail_tree_explainer)
    features = {name: 0.0 for name in FEATURE_NAMES}
    features["url_length"] = 80.0
    baseline = {name: 0.0 for name in FEATURE_NAMES}
    baseline["url_length"] = 20.0

    indicators = explain_module.explain(
        SimpleTreeModel(), None, features, 0.8, baseline=baseline
    )

    assert indicators[0]["feature"] == "url_length"
    assert indicators[0]["direction"] == "phishing"
    assert indicators[0]["impact"] > 0
    assert "increased phishing risk" in indicators[0]["reason"]


def test_perturbations():
    assert len(perturb_url("https://example.com"))>=5

def test_local_blocklist_matches_exact_and_subdomains_only(tmp_path, monkeypatch):
    blocklist = tmp_path / "phishing_hosts.txt"
    blocklist.write_text("# checked list\nphish.example\n", encoding="utf-8")
    monkeypatch.setattr(reputation_module, "BLOCKLIST_PATH", blocklist)
    monkeypatch.delenv("GOOGLE_SAFE_BROWSING_API_KEY", raising=False)

    assert reputation_module.check_url_reputation("https://login.phish.example/")["status"] == "threat"
    assert reputation_module.check_url_reputation("https://phish.example/")["matched_host"] == "phish.example"
    assert reputation_module.check_url_reputation("https://notphish.example/")["status"] == "local_only"


def test_no_api_key_keeps_lookup_local(tmp_path, monkeypatch):
    blocklist = tmp_path / "phishing_hosts.txt"
    blocklist.write_text("", encoding="utf-8")
    monkeypatch.setattr(reputation_module, "BLOCKLIST_PATH", blocklist)
    monkeypatch.delenv("GOOGLE_SAFE_BROWSING_API_KEY", raising=False)

    def fail_if_called(*_args, **_kwargs):
        raise AssertionError("external lookup must remain disabled without a key")

    monkeypatch.setattr(reputation_module, "urlopen", fail_if_called)
    result = reputation_module.check_url_reputation("https://unknown.example/")
    assert result["status"] == "local_only"


def test_safe_browsing_lookup_is_used_only_with_key(tmp_path, monkeypatch):
    blocklist = tmp_path / "phishing_hosts.txt"
    blocklist.write_text("", encoding="utf-8")
    monkeypatch.setattr(reputation_module, "BLOCKLIST_PATH", blocklist)
    monkeypatch.setenv("GOOGLE_SAFE_BROWSING_API_KEY", "test-key")
    captured = {}

    class FakeResponse:
        def __enter__(self):
            return self
        def __exit__(self, *_args):
            return False
        def read(self):
            return b'{"matches":[{"threatType":"SOCIAL_ENGINEERING"}]}'

    def fake_urlopen(request, timeout):
        captured["request"] = request
        captured["timeout"] = timeout
        return FakeResponse()

    monkeypatch.setattr(reputation_module, "urlopen", fake_urlopen)
    result = reputation_module.check_url_reputation("https://unknown.example/path")

    assert result["status"] == "threat"
    assert result["source"] == "Google Safe Browsing"
    assert result["threat_types"] == ["SOCIAL_ENGINEERING"]
    assert captured["timeout"] == 4
    assert b"unknown.example/path" in captured["request"].data


def test_reputation_threat_overrides_trusted_host_policy(monkeypatch):
    monkeypatch.setattr(main_module, "check_url_reputation", lambda _url: {
        "status": "threat", "source": "Google Safe Browsing",
        "threat_types": ["SOCIAL_ENGINEERING"],
    })
    with TestClient(app) as client:
        response = client.post("/api/ml/predict", json={"url": "https://leetcode.com/u/alice/"})
        body = response.json()
        assert response.status_code == 200
        assert body["prediction"] == "Phishing"
        assert body["risk_score"] == 100
        assert body["model_used"] == "Google Safe Browsing"


def test_trusted_host_prediction_reports_policy_source():
    with TestClient(app) as client:
        response = client.post("/api/ml/predict", json={"url": "https://leetcode.com/u/alice/"})
        assert response.status_code == 200
        body = response.json()
        assert body["prediction"] == "Legitimate"
        assert body["risk_score"] == 0
        assert body["model_used"] == "Trusted host policy"
        assert body["top_indicators"][0]["feature"] == "trusted_host"


def test_prediction_contract():
    with TestClient(app) as client:
        r=client.post("/api/ml/predict",json={"url":"https://www.wikipedia.org/"})
        assert r.status_code==200
        body=r.json(); assert body["label"] in (0,1) and 0<=body["risk_score"]<=100
        assert (body["prediction"]=="Legitimate")== (body["label"]==1)
        assert abs(body["risk_score"]-round(body["phishing_probability"]*100))<=1
        assert body["top_indicators"] and "reason" in body["top_indicators"][0]
        assert body["decision_confidence"] in {"Low", "Medium"}
        assert body["reputation_status"] == "local_only"

def test_invalid_url_rejected():
    with TestClient(app) as client:
        assert client.post("/api/ml/predict",json={"url":"   "}).status_code==422

def test_evaluation_error_analysis_shape():
    with TestClient(app) as client:
        response=client.get("/api/ml/evaluation")
        assert response.status_code==200
        assert "models" in response.json()
        assert set(response.json()["error_analysis"])=={"false_positives","false_negatives"}
