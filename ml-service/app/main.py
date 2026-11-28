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

@app.post("/predict")
@app.post("/api/ml/predict")
def predict(body:PredictRequest):
    if state["bundle"] is None: ensure_model()
    url=body.url.strip(); normalized=normalize_url(url); features=extract_features(url); bundle=state["bundle"]
    trusted=trusted_host(url)
    if trusted:
        return {"url":url,"normalized_url":normalized,"prediction":"Legitimate","label":1,"phishing_probability":0.0,"risk_score":0,"risk_level":"Low","model_used":"Trusted host policy","extracted_features":features,"top_indicators":[{"feature":"trusted_host","value":trusted,"impact":-1.0,"direction":"legitimate","reason":"Exact hostname matches UrlXplain's local trusted-host policy; this is not an external reputation check."}]}
    probability=float(bundle["model"].predict_proba(pd.DataFrame([feature_vector(url)],columns=FEATURE_NAMES))[0,1]); label=int(probability>=.5)
    # Dataset label convention: 1=legitimate, 0=phishing.
    score=round((1-probability)*100); level="Low" if score<35 else "Medium" if score<70 else "High"
    indicators=explain(bundle["model"],bundle.get("scaler"),features,1-probability,baseline=bundle.get("feature_baseline"))
    return {"url":url,"normalized_url":normalized,"prediction":"Phishing" if label==0 else "Legitimate","label":label,"phishing_probability":round(1-probability,6),"risk_score":score,"risk_level":level,"model_used":bundle["model_name"],"extracted_features":features,"top_indicators":indicators}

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
