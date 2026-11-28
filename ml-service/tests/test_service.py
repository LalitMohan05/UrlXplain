from fastapi.testclient import TestClient
from app.features import extract_features, FEATURE_NAMES
from app.evaluate import perturb_url

from app.main import app

def test_feature_extraction_shape_and_determinism():
    f=extract_features("https://secure.example.com/login?account=1")
    assert list(f)==FEATURE_NAMES and f==extract_features("https://secure.example.com/login?account=1")
    assert f["is_https"]==1 and f["has_suspicious_tokens"]==1

def test_perturbations():
    assert len(perturb_url("https://example.com"))>=5

def test_prediction_contract():
    with TestClient(app) as client:
        r=client.post("/api/ml/predict",json={"url":"https://www.wikipedia.org/"})
        assert r.status_code==200
        body=r.json(); assert body["label"] in (0,1) and 0<=body["risk_score"]<=100
        assert (body["prediction"]=="Legitimate")== (body["label"]==1)
        assert abs(body["risk_score"]-round(body["phishing_probability"]*100))<=1
        assert body["top_indicators"] and "reason" in body["top_indicators"][0]

def test_invalid_url_rejected():
    with TestClient(app) as client:
        assert client.post("/api/ml/predict",json={"url":"   "}).status_code==422

def test_evaluation_error_analysis_shape():
    with TestClient(app) as client:
        response=client.get("/api/ml/evaluation")
        assert response.status_code==200
        assert "models" in response.json()
        assert set(response.json()["error_analysis"])=={"false_positives","false_negatives"}
