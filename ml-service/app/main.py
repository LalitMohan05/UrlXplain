from __future__ import annotations
import json, os, threading
from contextlib import asynccontextmanager
from pathlib import Path
import joblib
import pandas as pd
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from .features import FEATURE_NAMES, extract_features, feature_vector, normalize_url, trusted_host
from .schemas import PredictRequest
from .explain import explain
from .train import ARTIFACTS, train
from .evaluate import evaluate
from .reputation import check_url_reputation

ROOT=Path(__file__).resolve().parents[1]; DATA_DIR=Path(os.getenv("URLXPLAIN_DATA_DIR",str(Path(__file__).resolve().parents[2]/"data"))); MODEL_PATH=ARTIFACTS/"model.joblib"; lock=threading.Lock(); state={"bundle":None}
def ensure_model():
    ARTIFACTS.mkdir(parents=True,exist_ok=True)
    if MODEL_PATH.exists():
        try:
            state["bundle"]=joblib.load(MODEL_PATH)
            report_path=ARTIFACTS/"evaluation.json"
            if not report_path.exists() or not json.loads(report_path.read_text()).get("robustness",{}).get("samples"):
                evaluate()
            return
        except Exception:
            state["bundle"]=None
    from scripts.generate_sample_data import generate
    DATA_DIR.mkdir(parents=True,exist_ok=True)
    sample=DATA_DIR/"sample_urls.csv"
    dataset=next((p for p in [DATA_DIR/"PhiUSIIL_Phishing_URL_Dataset.csv",DATA_DIR/"phiusiil.csv",sample] if p.exists()),None)
    if dataset is None: generate(sample,1200); dataset=sample
    train(dataset)
    state["bundle"]=joblib.load(MODEL_PATH)
    evaluate()
@asynccontextmanager
async def lifespan(app:FastAPI):
    ensure_model(); yield
app=FastAPI(title="UrlXplain ML Service",version="1.0.0",lifespan=lifespan)
app.add_middleware(CORSMiddleware,allow_origins=["*"],allow_methods=["*"],allow_headers=["*"])

@app.get("/health")
@app.get("/api/ml/health")
def health():
    ready=state["bundle"] is not None or MODEL_PATH.exists()
    return {"status":"healthy" if ready else "starting","model_ready":ready,"model_used":state["bundle"]["model_name"] if state["bundle"] else None}

def _phishing_probability(model, frame) -> float:
    classes = list(model.classes_)
    legitimate_index = classes.index(1) if 1 in classes else 1
    return 1.0 - float(model.predict_proba(frame)[0, legitimate_index])


def _model_confidence(probabilities: list[float], active_probability: float) -> str:
    spread = max(probabilities) - min(probabilities) if probabilities else 1.0
    margin = abs(active_probability - 0.5)
    if spread >= 0.25 or margin < 0.10:
        return "Low"
    return "Medium"


@app.post("/predict")
@app.post("/api/ml/predict")
def predict(body:PredictRequest):
    if state["bundle"] is None: ensure_model()
    url=body.url.strip(); normalized=normalize_url(url); features=extract_features(url); bundle=state["bundle"]
    reputation=check_url_reputation(url)
    if reputation["status"] == "threat":
        source=reputation["source"]
        threat_types=reputation.get("threat_types") or ["KNOWN_THREAT"]
        reason=f"{source} reports this URL or hostname as a threat ({', '.join(threat_types)})."
        return {"url":url,"normalized_url":normalized,"prediction":"Phishing","label":0,"phishing_probability":1.0,"risk_score":100,"risk_level":"High","model_used":source,"decision_confidence":"High","reputation_status":"threat","reputation_source":source,"extracted_features":features,"top_indicators":[{"feature":"threat_reputation","value":", ".join(threat_types),"impact":1.0,"direction":"phishing","reason":reason}]}
    trusted=trusted_host(url)
    if trusted:
        return {"url":url,"normalized_url":normalized,"prediction":"Legitimate","label":1,"phishing_probability":0.0,"risk_score":0,"risk_level":"Low","model_used":"Trusted host policy","decision_confidence":"Medium","reputation_status":reputation["status"],"reputation_source":reputation["source"],"extracted_features":features,"top_indicators":[{"feature":"trusted_host","value":trusted,"impact":-1.0,"direction":"legitimate","reason":"Exact hostname matches UrlXplain's local trusted-host policy; this is not an external reputation check."}]}

    frame=pd.DataFrame([feature_vector(url)],columns=FEATURE_NAMES)
    models=bundle.get("models") or {bundle["model_name"]:bundle["model"]}
    model_probabilities={name:_phishing_probability(model,frame) for name,model in models.items()}
    probability=model_probabilities.get(bundle["model_name"])
    if probability is None:
        probability=_phishing_probability(bundle["model"],frame)
    label=int(probability>=.5)
    score=round(probability*100); level="Low" if score<35 else "Medium" if score<70 else "High"
    indicators=explain(bundle["model"],bundle.get("scaler"),features,probability,baseline=bundle.get("feature_baseline"))
    return {"url":url,"normalized_url":normalized,"prediction":"Phishing" if label==1 else "Legitimate","label":1-label,"phishing_probability":round(probability,6),"risk_score":score,"risk_level":level,"model_used":bundle["model_name"],"decision_confidence":_model_confidence(list(model_probabilities.values()),probability),"reputation_status":reputation["status"],"reputation_source":reputation["source"],"extracted_features":features,"top_indicators":indicators}

@app.get("/evaluate")
@app.get("/api/ml/evaluation")
def get_evaluation():
    path=ARTIFACTS/"evaluation.json"
    if not path.exists(): return evaluate()
    return json.loads(path.read_text())
@app.get("/metrics")
def metrics(): return get_evaluation()
@app.post("/api/ml/retrain")
def retrain():
    with lock:
        data=next((p for p in [DATA_DIR/"PhiUSIIL_Phishing_URL_Dataset.csv",DATA_DIR/"phiusiil.csv",DATA_DIR/"sample_urls.csv"] if p.exists()),None)
        if data is None: raise HTTPException(400,"No training dataset found in data/")
        try:
            report=train(data)
            state["bundle"]=joblib.load(MODEL_PATH)
            report=evaluate()
            return {"status":"complete","best_model":report["best_model"]}
        except Exception as e: raise HTTPException(400,str(e))
