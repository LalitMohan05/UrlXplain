from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import platform
import random
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import joblib
import numpy as np
import pandas as pd
from sklearn.base import clone
from sklearn.metrics import (
    accuracy_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedGroupKFold, StratifiedKFold

from .features import FEATURE_NAMES, extract_features, normalize_url
from .train import ARTIFACTS, URL_CANDIDATES, build_models, load_dataset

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
def _registered_domain(url: str, extractor) -> str:
    try:
        host=(urlsplit(normalize_url(url)).hostname or "").lower().rstrip(".")
    except ValueError:
        host=""
    if not host:
        return "<missing-host>"
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    suffix=extractor(host).top_domain_under_public_suffix
    return suffix or host


def _positive_phishing_probability(model, X):
    classes=list(model.classes_)
    legitimate_index=classes.index(1) if 1 in classes else 1
    return 1.0-model.predict_proba(X)[:,legitimate_index]


def _research_metrics(actual, probabilities):
    predictions=(probabilities>=.5).astype(int)
    tn,fp,fn,tp=confusion_matrix(actual,predictions,labels=[0,1]).ravel()
    return {
        "accuracy":float(accuracy_score(actual,predictions)),
        "precision":float(precision_score(actual,predictions,zero_division=0)),
        "recall":float(recall_score(actual,predictions,zero_division=0)),
        "f1":float(f1_score(actual,predictions,zero_division=0)),
        "roc_auc":float(roc_auc_score(actual,probabilities)) if len(np.unique(actual))==2 else 0.0,
        "brier_score":float(brier_score_loss(actual,probabilities)),
        "confusion_matrix":{"tp":int(tp),"fp":int(fp),"tn":int(tn),"fn":int(fn)},
    }


def _cross_validation_report(X, y, splitter, groups=None, domain_disjoint=False):
    actual_all=(1-y.to_numpy()).astype(int)
    outputs={}
    out_of_fold={}
    fold_splits=splitter.split(X,y,groups) if domain_disjoint else splitter.split(X,y)
    for fold,(train_idx,test_idx) in enumerate(fold_splits,start=1):
        fitted_models=build_models()
        if not outputs:
            outputs={name:[] for name in fitted_models}
            out_of_fold={name:np.full(len(X),np.nan,dtype=float) for name in fitted_models}
        train_domains=set(groups.iloc[train_idx]) if groups is not None else set()
        test_domains=set(groups.iloc[test_idx]) if groups is not None else set()
        overlap=len(train_domains & test_domains) if groups is not None else None
        if domain_disjoint and overlap:
            raise RuntimeError("Registered-domain leakage detected in a domain-disjoint fold")
        for name,prototype in fitted_models.items():
            model=clone(prototype)
            model.fit(X.iloc[train_idx],y.iloc[train_idx])
            probabilities=_positive_phishing_probability(model,X.iloc[test_idx])
            actual=actual_all[test_idx]
            out_of_fold[name][test_idx]=probabilities
            outputs[name].append({
                "fold":fold,
                "train_rows":int(len(train_idx)),
                "test_rows":int(len(test_idx)),
                "overlap_registered_domains":overlap,
                "metrics":_research_metrics(actual,probabilities),
            })
    report={}
    for name,folds in outputs.items():
        metric_names=["accuracy","precision","recall","f1","roc_auc","brier_score"]
        fold_summary={}
        for metric in metric_names:
            values=[row["metrics"][metric] for row in folds]
            fold_summary[metric]={"mean":float(np.mean(values)),"std":float(np.std(values,ddof=1)) if len(values)>1 else 0.0}
        report[name]={"folds":folds,"fold_mean_std":fold_summary,"pooled_oof":_research_metrics(actual_all,out_of_fold[name])}
    return report,out_of_fold


def _domain_clustered_f1_intervals(actual_by_seed, groups, random_probabilities, grouped_probabilities, model_names, repetitions=1000, seed=2026):
    """Paired percentile bootstrap of F1, resampling whole registered domains."""
    domain_codes, domain_names = pd.factorize(np.asarray(groups), sort=True)
    n_domains = len(domain_names)
    if n_domains < 2:
        raise ValueError("Domain-cluster bootstrap requires at least two registered domains")

    repeated_domain_codes = np.tile(domain_codes, len(actual_by_seed))
    actual = np.concatenate([labels for _, labels in actual_by_seed])
    actual_positive = actual == 1
    actual_negative = actual == 0
    if len(actual) != len(repeated_domain_codes):
        raise ValueError("Domain groups and repeated out-of-fold labels are misaligned")

    rng = np.random.default_rng(seed)
    comparison = {}
    for name in model_names:
        random_scores = np.concatenate([random_probabilities[run_seed][name] for run_seed, _ in actual_by_seed])
        grouped_scores = np.concatenate([grouped_probabilities[run_seed][name] for run_seed, _ in actual_by_seed])
        if len(random_scores) != len(actual) or len(grouped_scores) != len(actual):
            raise ValueError("Domain groups and repeated out-of-fold scores are misaligned")

        counts = []
        for scores in (random_scores, grouped_scores):
            predictions = (scores >= .5).astype(int)
            per_domain = np.column_stack([
                np.bincount(repeated_domain_codes, weights=actual_positive & (predictions == 1), minlength=n_domains),
                np.bincount(repeated_domain_codes, weights=actual_negative & (predictions == 1), minlength=n_domains),
                np.bincount(repeated_domain_codes, weights=actual_positive & (predictions == 0), minlength=n_domains),
            ])
            counts.append(per_domain)

        bootstrap_f1 = np.empty((repetitions, 2), dtype=float)
        for iteration in range(repetitions):
            sampled = rng.integers(0, n_domains, size=n_domains)
            multiplicities = np.bincount(sampled, minlength=n_domains)
            for protocol_index, per_domain in enumerate(counts):
                tp, fp, fn = multiplicities @ per_domain
                denominator = 2 * tp + fp + fn
                bootstrap_f1[iteration, protocol_index] = 2 * tp / denominator if denominator else 0.0

        difference = bootstrap_f1[:, 1] - bootstrap_f1[:, 0]
        comparison[name] = {
            "random_f1_ci95": [float(value) for value in np.percentile(bootstrap_f1[:, 0], [2.5, 97.5])],
            "registered_domain_disjoint_f1_ci95": [float(value) for value in np.percentile(bootstrap_f1[:, 1], [2.5, 97.5])],
            "domain_disjoint_minus_random_f1_ci95": [float(value) for value in np.percentile(difference, [2.5, 97.5])],
            "bootstrap_point_estimates": {
                "random_f1": float(_research_metrics(actual, random_scores)["f1"]),
                "registered_domain_disjoint_f1": float(_research_metrics(actual, grouped_scores)["f1"]),
                "difference": float(_research_metrics(actual, grouped_scores)["f1"] - _research_metrics(actual, random_scores)["f1"]),
            },
        }
    return {
        "method": "paired percentile bootstrap resampling registered domains with replacement; all URLs and repeats for a sampled domain remain together",
        "unit": "registered domain (eTLD+1)",
        "repetitions": repetitions,
        "random_seed": seed,
        "confidence_level": 0.95,
        "note": "Intervals quantify domain-sampling uncertainty conditional on the repeated out-of-fold predictions; they do not capture all model-training or dataset-source uncertainty.",
        "models": comparison,
    }


def _combine_cv_runs(runs, probabilities_by_seed, actual_by_seed):
    model_names=list(runs[0]["models"])
    metric_names=["accuracy","precision","recall","f1","roc_auc","brier_score"]
    combined={}
    for name in model_names:
        folds=[]
        for run in runs:
            seed=run["seed"]
            for fold in run["models"][name]["folds"]:
                folds.append({"seed":seed,**fold})
        fold_summary={}
        for metric in metric_names:
            values=[row["metrics"][metric] for row in folds]
            fold_summary[metric]={"mean":float(np.mean(values)),"std":float(np.std(values,ddof=1)) if len(values)>1 else 0.0}
        per_seed=[]
        for seed,actual in actual_by_seed:
            per_seed.append({"seed":seed,"metrics":_research_metrics(actual,probabilities_by_seed[seed][name])})
        combined_probabilities=np.concatenate([probabilities_by_seed[seed][name] for seed,_ in actual_by_seed])
        combined_actual=np.concatenate([actual for _,actual in actual_by_seed])
        repeat_summary={}
        for metric in metric_names:
            values=[row["metrics"][metric] for row in per_seed]
            repeat_summary[metric]={"mean":float(np.mean(values)),"std":float(np.std(values,ddof=1)) if len(values)>1 else 0.0}
        combined[name]={
            "folds":folds,
            "fold_mean_std":fold_summary,
            "per_seed_pooled_oof":per_seed,
            "repeat_pooled_mean_std":repeat_summary,
            "pooled_oof":_research_metrics(combined_actual,combined_probabilities),
        }
    return combined


def run_research_evaluation(dataset: str|Path, folds: int=5, output: str|Path|None=None, repeats: int=3, bootstrap_repetitions: int=1000):
    if folds<2:
        raise ValueError("Research evaluation requires at least two folds")
    if repeats<1:
        raise ValueError("Research evaluation requires at least one repeat")
    if bootstrap_repetitions<100:
        raise ValueError("Domain bootstrap requires at least 100 repetitions")
    X,y,mode=load_dataset(dataset)
    if y.nunique()!=2:
        raise ValueError("Research evaluation requires both legitimate and phishing labels")
    columns=pd.read_csv(dataset,nrows=0).columns
    url_col=next((column for column in URL_CANDIDATES if column in columns),None)
    if not url_col:
        raise ValueError("Domain-disjoint evaluation requires a raw URL column")
    df=pd.read_csv(dataset,usecols=[url_col],low_memory=False)
    urls=df.loc[X.index,url_col].fillna("").astype(str)
    try:
        import tldextract
    except ImportError as exc:
        raise RuntimeError("Install requirements-research.txt to run registered-domain evaluation") from exc
    extractor=tldextract.TLDExtract(suffix_list_urls=())
    groups=urls.map(lambda url:_registered_domain(url,extractor))
    groups.index=X.index
    minimum_domains=min(groups.loc[y.eq(label)].nunique() for label in (0,1))
    if minimum_domains<folds:
        raise ValueError(f"Each class needs at least {folds} registered domains; the smaller class has {minimum_domains}")
    seeds=[42+index for index in range(repeats)]
    random_runs=[]; grouped_runs=[]; random_probabilities={}; grouped_probabilities={}; actual_by_seed=[]
    for seed in seeds:
        random_cv=StratifiedKFold(n_splits=folds,shuffle=True,random_state=seed)
        grouped_cv=StratifiedGroupKFold(n_splits=folds,shuffle=True,random_state=seed)
        random_report,random_oof=_cross_validation_report(X,y,random_cv,groups)
        grouped_report,grouped_oof=_cross_validation_report(X,y,grouped_cv,groups,domain_disjoint=True)
        random_runs.append({"seed":seed,"models":random_report})
        grouped_runs.append({"seed":seed,"models":grouped_report})
        random_probabilities[seed]=random_oof
        grouped_probabilities[seed]=grouped_oof
        actual_by_seed.append((seed,(1-y.to_numpy()).astype(int)))
    result={
        "experiment":"random_vs_registered_domain_disjoint_cross_validation",
        "dataset":Path(dataset).name,
        "source_mode":mode,
        "rows":int(len(X)),
        "features":len(FEATURE_NAMES),
        "class_counts":{"legitimate":int((y==1).sum()),"phishing":int((y==0).sum())},
        "registered_domains":int(groups.nunique()),
        "folds_per_repeat":folds,
        "repeats":repeats,
        "seeds":seeds,
        "positive_metric_class":"Phishing (dataset label 0)",
        "threshold":0.5,
        "reputation_policy_included":False,
        "feature_names":FEATURE_NAMES,
        "models":list(build_models()),
        "dataset_sha256":_sha256_file(dataset),
        "software_versions":_software_versions(),
        "random_stratified":_combine_cv_runs(random_runs,random_probabilities,actual_by_seed),
        "registered_domain_disjoint":_combine_cv_runs(grouped_runs,grouped_probabilities,actual_by_seed),
        "domain_cluster_bootstrap_f1":_domain_clustered_f1_intervals(
            actual_by_seed, groups.to_numpy(), random_probabilities, grouped_probabilities,
            list(random_runs[0]["models"]), repetitions=bootstrap_repetitions,
        ),
        "grouping_method":"eTLD+1 from tldextract's bundled Public Suffix List; no network fetch",
    }
    destination=Path(output) if output else ARTIFACTS/"research_evaluation.json"
    destination.parent.mkdir(parents=True,exist_ok=True)
    result["report_file"]=str(destination)
    destination.write_text(json.dumps(result,indent=2))
    return result


def _sha256_file(path: str|Path) -> str:
    digest=hashlib.sha256()
    with Path(path).open("rb") as file:
        for chunk in iter(lambda:file.read(1024*1024),b""):
            digest.update(chunk)
    return digest.hexdigest()


def _software_versions() -> dict[str,str]:
    packages={"pandas":"pandas","numpy":"numpy","scikit_learn":"scikit-learn","tldextract":"tldextract","xgboost":"xgboost"}
    versions={"python":platform.python_version()}
    for key,package in packages.items():
        try:
            versions[key]=version(package)
        except PackageNotFoundError:
            versions[key]="not installed"
    return versions


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--external-dataset")
    p.add_argument("--research-dataset")
    p.add_argument("--folds",type=int,default=5)
    p.add_argument("--repeats",type=int,default=3)
    p.add_argument("--bootstrap-repetitions",type=int,default=1000)
    p.add_argument("--output")
    a=p.parse_args()
    if a.research_dataset:
        print(json.dumps(run_research_evaluation(a.research_dataset,folds=a.folds,output=a.output,repeats=a.repeats,bootstrap_repetitions=a.bootstrap_repetitions),indent=2))
    else:
        print(json.dumps(evaluate(a.external_dataset),indent=2))
