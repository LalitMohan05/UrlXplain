from __future__ import annotations
import argparse, json, os, sys
from pathlib import Path
import joblib, numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from .features import FEATURE_NAMES, extract_features
from .explain import explain

ROOT=Path(__file__).resolve().parents[1]; ARTIFACTS=ROOT/"artifacts"
LABEL_CANDIDATES=("label","Label","CLASS_LABEL","class_label","status","target","phishing")
URL_CANDIDATES=("url","URL","WebsiteURL","website_url","URLAddress","url_address")
# Numeric-only fallback maps PhiUSIIL's URL-derived columns into the shared lexical feature schema.
PHI_MAP={"url_length":["URLLength","url_length"],"domain_length":["DomainLength","domain_length"],"tld_length":["TLDLength","tld_length"],"is_https":["IsHTTPS","is_https"],"num_subdomains":["NoOfSubDomain","NoOfSubdomains","num_subdomains"],"num_dots":["NoOfDotsInURL","num_dots"],"num_hyphens":["NoOfHyphenInURL","num_hyphens"],"num_underscores":["NoOfUnderScoreInURL","num_underscores"],"num_slashes":["NoOfSlashInURL","num_slashes"],"num_digits":["NoOfDegitsInURL","NoOfDigitsInURL","num_digits"],"num_query_params":["NoOfQueryParameters","num_query_params"],"num_ampersands":["NoOfAmpersandInURL","num_ampersands"],"has_ip_address":["IsDomainIP","has_ip_address"],"has_punycode":["HasPunycode","has_punycode"]}

def _label_series(s):
    if pd.api.types.is_numeric_dtype(s):
        numeric=pd.to_numeric(s,errors="coerce")
        return numeric.map(lambda x: np.nan if pd.isna(x) else 1 if x > 0 else 0)
    vals=s.astype(str).str.lower().str.strip()
    return vals.map(lambda x: 1 if x in {"1","legitimate","legit","benign","safe","good"} else 0 if x in {"0","phishing","phish","malicious","bad"} else np.nan)

def load_dataset(csv_path: str|Path, sample_size: int|None=None):
    df=pd.read_csv(csv_path, low_memory=False)
    label_col=next((c for c in LABEL_CANDIDATES if c in df.columns),None)
    if label_col is None: raise ValueError(f"No label column found. Expected one of {LABEL_CANDIDATES}")
    y=_label_series(df[label_col]); valid=y.notna(); df=df.loc[valid].copy(); y=y.loc[valid].astype(int)
    url_col=next((c for c in URL_CANDIDATES if c in df.columns),None)
    if url_col:
        urls=df[url_col].fillna("").astype(str)
        X=pd.DataFrame([extract_features(u) for u in urls],columns=FEATURE_NAMES,index=df.index)
        source_mode=f"raw URL column: {url_col}"
    else:
        X=pd.DataFrame(index=df.index)
        for feature, aliases in PHI_MAP.items():
            col=next((c for c in aliases if c in df.columns),None)
            X[feature]=pd.to_numeric(df[col],errors="coerce") if col else 0.0
        # PhiUSIIL URL similarity/character probabilities are intentionally excluded: they are not lexical URL fields.
        for name in FEATURE_NAMES:
            if name not in X: X[name]=0.0
        X=X[FEATURE_NAMES].fillna(0)
        source_mode="PhiUSIIL numeric URL-only subset mapped to shared schema"
    if sample_size and len(X)>sample_size:
        if sample_size < 2:
            raise ValueError("--sample-size must be at least 2 when sampling")
        X, _, y, _ = train_test_split(X,y,train_size=sample_size,random_state=42,stratify=y)
    return X.astype(float), y.astype(int), source_mode

def build_models():
    models={"Logistic Regression":make_pipeline(StandardScaler(),LogisticRegression(max_iter=1500,class_weight="balanced",random_state=42)),"Random Forest":RandomForestClassifier(n_estimators=140,max_depth=18,min_samples_leaf=2,class_weight="balanced_subsample",random_state=42,n_jobs=-1)}
    try:
        from xgboost import XGBClassifier
        models["XGBoost"]=XGBClassifier(n_estimators=130,max_depth=5,learning_rate=.08,subsample=.9,colsample_bytree=.9,eval_metric="logloss",n_jobs=2,random_state=42)
    except ImportError: pass
    return models


def train(csv_path: str|Path, sample_size: int|None=None):
    ARTIFACTS.mkdir(parents=True,exist_ok=True)
    X,y,mode=load_dataset(csv_path,sample_size)
    if y.nunique()<2: raise ValueError("Training data must contain both legitimate (1) and phishing (0) classes")
    xtr,xte,ytr,yte=train_test_split(X,y,test_size=.2,random_state=42,stratify=y)
    models=build_models()
    metrics={}; trained={}
    for name,model in models.items():
        model.fit(xtr,ytr); trained[name]=model
        probs=model.predict_proba(xte)[:,1]
        phishing_probs=1-probs; true_phishing=1-yte.to_numpy(); pred_phishing=(phishing_probs>=.5).astype(int)
        tn,fp,fn,tp=confusion_matrix(true_phishing,pred_phishing,labels=[0,1]).ravel()
        metrics[name]={"accuracy":float(accuracy_score(true_phishing,pred_phishing)),"precision":float(precision_score(true_phishing,pred_phishing,zero_division=0)),"recall":float(recall_score(true_phishing,pred_phishing,zero_division=0)),"f1":float(f1_score(true_phishing,pred_phishing,zero_division=0)),"roc_auc":float(roc_auc_score(true_phishing,phishing_probs)) if yte.nunique()==2 else 0.0,"confusion_matrix":{"tp":int(tp),"fp":int(fp),"tn":int(tn),"fn":int(fn)}}
    best=max(metrics,key=lambda k:metrics[k]["f1"])
    bundle={"model":trained[best],"models":trained,"model_name":best,"feature_names":FEATURE_NAMES,"feature_baseline":X.median().to_dict(),"scaler":trained[best].named_steps["standardscaler"] if hasattr(trained[best],"named_steps") else None}
    joblib.dump(bundle,ARTIFACTS/"model.joblib")
    report={"dataset":str(csv_path),"source_mode":mode,"rows":int(len(X)),"features":FEATURE_NAMES,"best_model":best,"models":metrics,"cross_dataset":[],"robustness":{},"error_analysis":{"false_positives":[],"false_negatives":[]}}
    (ARTIFACTS/"evaluation.json").write_text(json.dumps(report,indent=2))
    # Save holdout errors with explainable feature values for practical review.
    errors=[]
    raw_df=pd.read_csv(csv_path,low_memory=False)
    raw_url_col=next((c for c in URL_CANDIDATES if c in raw_df.columns),None)
    holdout_probabilities=trained[best].predict_proba(xte)[:,1]
    for (idx, row), holdout_probability in zip(xte.iterrows(),holdout_probabilities):
        pr=float(holdout_probability); actual=int(yte.loc[idx]); predicted=int(pr>=.5)
        if predicted != actual:
            url=str(raw_df.loc[idx,raw_url_col]) if raw_url_col else ""
            feature_values={name:float(value) for name,value in row.to_dict().items()}
            indicators=explain(trained[best],bundle.get("scaler"),feature_values,1-pr,baseline=bundle.get("feature_baseline"))
            errors.append({"url":url,"actual":"Legitimate" if actual else "Phishing","predicted":"Legitimate" if predicted else "Phishing","phishing_probability":1-pr,"features":feature_values,"top_driving_features":indicators})
    report["error_analysis"]={"false_positives":[e for e in errors if e["actual"]=="Legitimate"],"false_negatives":[e for e in errors if e["actual"]=="Phishing"]}
    (ARTIFACTS/"evaluation.json").write_text(json.dumps(report,indent=2))
    return report


if __name__=="__main__":
    parser=argparse.ArgumentParser(); parser.add_argument("--dataset",default="data/sample_urls.csv"); parser.add_argument("--sample-size",type=int); args=parser.parse_args()
    print(json.dumps(train(args.dataset,args.sample_size),indent=2))
