"""Deterministic lexical URL feature extraction shared by training and inference."""
from __future__ import annotations
import ipaddress, math, os, re
from collections import Counter
from urllib.parse import urlsplit, urlunsplit

FEATURE_NAMES = ["url_length", "domain_length", "tld_length", "path_length", "query_length", "has_ip_address", "is_https", "has_port", "num_subdomains", "num_dots", "num_hyphens", "num_underscores", "num_slashes", "num_digits", "num_special_chars", "num_query_params", "num_ampersands", "num_at_symbols", "num_percent_encoded", "digit_letter_ratio", "special_char_ratio", "domain_entropy", "has_suspicious_tokens", "is_shortened_url", "has_punycode"]
SUSPICIOUS_TOKENS = ("login", "verify", "update", "secure", "account", "banking", "signin", "confirm", "paypal", "wp-admin")
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rebrand.ly", "shorturl.at"}
SPECIAL_RE = re.compile(r"[^A-Za-z0-9]")

def normalize_url(url: str) -> str:
    value = url.strip()
    if not value:
        return value
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        value = "http://" + value
    return value


DEFAULT_TRUSTED_HOSTS = frozenset({
    "amazon.com", "apple.com", "example.com", "github.com", "google.com",
    "leetcode.com", "microsoft.com", "mozilla.org", "python.org",
    "reddit.com", "stackoverflow.com", "wikipedia.org", "youtube.com",
})

def trusted_host(url: str) -> str | None:
    """Return a configured exact trusted hostname, if the URL is an ordinary web URL."""
    try:
        parts = urlsplit(normalize_url(url))
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError:
        return None
    if parts.scheme.lower() != "https" or parts.username or parts.password or port not in (None, 443):
        return None
    host = host.removeprefix("www.")
    configured = os.getenv("URLXPLAIN_TRUSTED_DOMAINS", "").strip()
    trusted = (
        {item.strip().lower().rstrip(".").removeprefix("www.") for item in configured.split(",") if item.strip()}
        if configured else DEFAULT_TRUSTED_HOSTS
    )
    return host if host in trusted else None

def extract_features(url: str) -> dict[str, float]:
    raw = normalize_url(url)
    parts = urlsplit(raw)
    # Treat www-prefixed and bare root homepages as equivalent model inputs.
    # Keep the API's normalized_url unchanged; this only canonicalizes model features.
    netloc = parts.netloc
    authority_start = netloc.rfind("@") + 1
    if netloc[authority_start:].lower().startswith("www."):
        netloc = netloc[:authority_start] + netloc[authority_start + 4:]
    parts = parts._replace(netloc=netloc, path=parts.path or "/")
    raw = urlunsplit(parts)
    parts = urlsplit(raw)
    host = (parts.hostname or "").lower().rstrip(".")
    try:
        is_ip = 1.0 if ipaddress.ip_address(host.strip("[]")) else 0.0
    except ValueError:
        is_ip = 0.0
    labels = [x for x in host.split(".") if x]
    tld = labels[-1] if len(labels) > 1 else ""
    path = parts.path or ""
    query = parts.query or ""
    letters = sum(c.isalpha() for c in raw)
    digits = sum(c.isdigit() for c in raw)
    special = sum(not c.isalnum() for c in raw)
    counts = Counter(host)
    entropy = -sum((n / len(host)) * math.log2(n / len(host)) for n in counts.values()) if host else 0.0
    try:
        port = 1.0 if parts.port is not None else 0.0
    except ValueError:
        port = 1.0
    try:
        query_params = len([p for p in query.split("&") if p])
    except Exception:
        query_params = 0
    short_domain = host[4:] if host.startswith("www.") else host
    values = {
        "url_length": len(raw), "domain_length": len(host), "tld_length": len(tld), "path_length": len(path), "query_length": len(query),
        "has_ip_address": is_ip, "is_https": float(parts.scheme.lower() == "https"), "has_port": port,
        "num_subdomains": float(max(0, len(labels) - 2)) if is_ip == 0 else 0.0,
        "num_dots": raw.count("."), "num_hyphens": raw.count("-"), "num_underscores": raw.count("_"), "num_slashes": raw.count("/"),
        "num_digits": digits, "num_special_chars": special, "num_query_params": query_params, "num_ampersands": raw.count("&"),
        "num_at_symbols": raw.count("@"), "num_percent_encoded": len(re.findall(r"%[0-9a-fA-F]{2}", raw)),
        "digit_letter_ratio": digits / max(letters, 1), "special_char_ratio": special / max(len(raw), 1), "domain_entropy": entropy,
        "has_suspicious_tokens": float(any(token in raw.lower() for token in SUSPICIOUS_TOKENS)),
        "is_shortened_url": float(short_domain in SHORTENERS), "has_punycode": float("xn--" in host),
    }
    return {name: float(values[name]) for name in FEATURE_NAMES}

def feature_vector(url: str) -> list[float]:
    features = extract_features(url)
    return [features[name] for name in FEATURE_NAMES]
