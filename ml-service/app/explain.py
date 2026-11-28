"""Human-readable feature contributions for URL predictions."""
from __future__ import annotations
from functools import lru_cache
from .features import FEATURE_NAMES

@lru_cache(maxsize=4)
def _tree_explainer(model):
    import shap
    return shap.TreeExplainer(model)

DESCRIPTIONS = {
 "url_length": ("URL length", "chars"), "domain_length": ("domain length", "chars"), "tld_length": ("top-level domain length", "chars"),
 "path_length": ("path length", "chars"), "query_length": ("query length", "chars"), "has_ip_address": ("IP address host", ""),
 "is_https": ("HTTPS encryption", ""), "has_port": ("non-standard port", ""), "num_subdomains": ("subdomain count", ""),
 "num_dots": ("dot count", ""), "num_hyphens": ("hyphen count", ""), "num_underscores": ("underscore count", ""),
 "num_slashes": ("slash count", ""), "num_digits": ("digit count", ""), "num_special_chars": ("special character count", ""),
 "num_query_params": ("query parameter count", ""), "num_ampersands": ("ampersand count", ""), "num_at_symbols": ("@ symbol", ""),
 "num_percent_encoded": ("percent-encoded character count", ""), "digit_letter_ratio": ("digit-to-letter ratio", ""),
 "special_char_ratio": ("special character ratio", ""), "domain_entropy": ("domain character entropy", ""),
 "has_suspicious_tokens": ("suspicious security-related wording", ""), "is_shortened_url": ("known URL shortener", ""), "has_punycode": ("internationalized punycode domain", "")}

def explain(model, scaler, features: dict[str, float], phishing_probability: float, top_n: int = 5, baseline: dict[str, float] | None = None) -> list[dict]:
    names = FEATURE_NAMES
    vector = [features[n] for n in names]
    named_steps = getattr(model, "named_steps", {})
    estimator = list(named_steps.values())[-1] if named_steps else model
    try:
        transformed = scaler.transform([vector])[0] if scaler is not None else vector
    except Exception:
        transformed = vector
    contributions = []
    if hasattr(estimator, "coef_"):
        # The positive class in the training data is Legitimate; invert its logit contributions.
        coef = estimator.coef_[0]
        contributions = [float(-a*b) for a,b in zip(coef, transformed)]
    elif hasattr(estimator, "feature_importances_"):
        try:
            values = _tree_explainer(estimator)([vector]).values
            if isinstance(values, list):
                contributions = [-float(v) for v in values[1][0]]
            else:
                values = values[0]
                if getattr(values, "ndim", 1) == 2:
                    contributions = [-float(v) for v in values[:, 1]]
                else:
                    contributions = [-float(v) for v in values]
        except Exception:
            # Feature importance has no direction. Estimate signed local impact by
            # replacing one feature at a time with its training-set median.
            reference = baseline or {}
            reference_vector = [float(reference.get(name, 0.0)) for name in names]
            classes = list(getattr(estimator, "classes_", [0, 1]))
            legitimate_index = classes.index(1) if 1 in classes else 1
            def phishing_probability_for(values):
                return 1.0 - float(estimator.predict_proba([values])[0][legitimate_index])
            current_probability = phishing_probability_for(vector)
            contributions = []
            for index, name in enumerate(names):
                reference_row = list(vector)
                reference_row[index] = reference_vector[index]
                contributions.append(current_probability - phishing_probability_for(reference_row))
    else:
        contributions = [0.0] * len(names)
    result=[]
    for i in sorted(range(len(names)), key=lambda j: abs(contributions[j]), reverse=True)[:top_n]:
        name=names[i]; value=features[name]; impact=contributions[i]
        risk_direction = "increased" if impact >= 0 else "reduced"
        direction = "phishing" if impact >= 0 else "legitimate"
        label, unit = DESCRIPTIONS[name]
        shown = int(value) if value.is_integer() else round(value, 3)
        if name == "is_https":
            shown_value = "enabled" if value else "disabled"
        elif name in ("has_ip_address", "has_port", "has_suspicious_tokens", "is_shortened_url", "has_punycode"):
            shown_value = "present" if value else "not present"
        else:
            shown_value = f"{shown} {unit}" if unit else str(shown)
        reason = f"{label.capitalize()} is {shown_value}; this {risk_direction} phishing risk."
        result.append({"feature":name,"value":shown,"impact":round(float(impact),5),"direction":direction,"reason":reason})
    return result
