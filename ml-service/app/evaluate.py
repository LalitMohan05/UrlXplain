from __future__ import annotations
import argparse, json, random
from urllib.parse import urlsplit, urlunsplit
import numpy as np, pandas as pd
from sklearn.metrics import accuracy_score,precision_score,recall_score,f1_score,roc_auc_score,confusion_matrix
from .features import FEATURE_NAMES, extract_features, normalize_url
from .train import load_dataset, ARTIFACTS
import joblib

def perturb_url(url:str, rng:random.Random|None=None)->list[tuple[str,str]]:
    rng=rng or random.Random(7); n=normalize_url(url); parts=urlsplit(n)
    def make(netloc=None,path=None,query=None,scheme=None):
        return urlunsplit((scheme or parts.scheme,netloc or parts.netloc,path if path is not None else parts.path,query if query is not None else parts.query,parts.fragment))
    encoded_path=(parts.path or "/").replace("/","%2F",1)
    return [("random_subdomain",make(netloc=f"{rng.choice(['news','cdn','secure','account'])}.{parts.netloc}")),("benign_query",make(query=(parts.query+"&" if parts.query else "")+"ref=home")),("malicious_query",make(query=(parts.query+"&" if parts.query else "")+"verify=account&token=12345")),("path_depth",make(path=parts.path.rstrip("/")+"/account/verify")),("url_encoding",make(path=encoded_path)),("scheme_switch",make(scheme="https" if parts.scheme!="https" else "http"))]

def robustness_report(bundle, urls:list[str]):
    base=bundle["model"]; rows=[]
    for url in urls:
        base_p=1-float(base.predict_proba(pd.DataFrame([list(extract_features(url).values())],columns=FEATURE_NAMES))[0,1])
        for kind,changed in perturb_url(url):
            p=1-float(base.predict_proba(pd.DataFrame([list(extract_features(changed).values())],columns=FEATURE_NAMES))[0,1])
            rows.append({"url":url,"perturbation":kind,"perturbed_url":changed,"original_probability":round(base_p,5),"perturbed_probability":round(p,5),"risk_delta":round((p-base_p)*100,3),"prediction_flipped":(p>=.5)!=(base_p>=.5)})
    return {"samples":rows,"prediction_flip_rate":sum(r["prediction_flipped"] for r in rows)/max(len(rows),1),"mean_risk_score_delta":float(np.mean([r["risk_delta"] for r in rows])) if rows else 0.0,"mean_absolute_risk_delta":float(np.mean([abs(r["risk_delta"]) for r in rows])) if rows else 0.0}

def cross_dataset_report(bundle,path):
    X,y,mode=load_dataset(path); result={"dataset":str(path),"source_mode":mode,"rows":len(X),"models":{}}
    for name,model in bundle["models"].items():
        probs=1-model.predict_proba(X)[:,1]; actual=1-y.to_numpy(); pred=(probs>=.5).astype(int); tn,fp,fn,tp=confusion_matrix(actual,pred,labels=[0,1]).ravel()
        result["models"][name]={"accuracy":float(accuracy_score(actual,pred)),"precision":float(precision_score(actual,pred,zero_division=0)),"recall":float(recall_score(actual,pred,zero_division=0)),"f1":float(f1_score(actual,pred,zero_division=0)),"roc_auc":float(roc_auc_score(actual,probs)) if y.nunique()==2 else 0.0,"confusion_matrix":{"tp":int(tp),"fp":int(fp),"tn":int(tn),"fn":int(fn)}}
    return result

def evaluate(external_dataset=None):
    bundle=joblib.load(ARTIFACTS/"model.joblib"); report=json.loads((ARTIFACTS/"evaluation.json").read_text())
    urls=["https://www.wikipedia.org/", "http://secure-login.example.xyz/verify?token=12", "https://docs.python.org/3/"]
    report["robustness"]=robustness_report(bundle,urls)
    if external_dataset: report["cross_dataset"]=[cross_dataset_report(bundle,external_dataset)]
    (ARTIFACTS/"evaluation.json").write_text(json.dumps(report,indent=2)); return report
if __name__=="__main__":
    p=argparse.ArgumentParser(); p.add_argument("--external-dataset"); a=p.parse_args(); print(json.dumps(evaluate(a.external_dataset),indent=2))
