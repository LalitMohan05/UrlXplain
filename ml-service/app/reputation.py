"""Local threat-host list and optional Google Safe Browsing URL lookup."""
from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

from .features import normalize_url

LOGGER = logging.getLogger(__name__)
DATA_DIR = Path(os.getenv("URLXPLAIN_DATA_DIR", str(Path(__file__).resolve().parents[2] / "data")))
BLOCKLIST_PATH = Path(os.getenv("URLXPLAIN_BLOCKLIST_PATH", str(DATA_DIR / "phishing_hosts.txt")))
GOOGLE_LOOKUP_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
THREAT_TYPES = [
    "MALWARE",
    "SOCIAL_ENGINEERING",
    "UNWANTED_SOFTWARE",
    "POTENTIALLY_HARMFUL_APPLICATION",
]


def _hostname(url: str) -> str:
    try:
        return (urlsplit(normalize_url(url)).hostname or "").encode("idna").decode("ascii").lower().rstrip(".")
    except (UnicodeError, ValueError):
        return ""


def _blocklist_domains(path: Path | None = None) -> set[str]:
    path = path or BLOCKLIST_PATH
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return set()
    except OSError as exc:
        LOGGER.warning("Could not read local URL blocklist (%s)", type(exc).__name__)
        return set()

    domains: set[str] = set()
    for line in lines:
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue
        try:
            if "://" in entry:
                entry = urlsplit(entry).hostname or ""
            else:
                entry = entry.split("/", 1)[0]
        except ValueError:
            continue
        entry = entry.lower().removeprefix("*.").removeprefix(".").rstrip(".")
        try:
            entry = entry.encode("idna").decode("ascii")
        except UnicodeError:
            continue
        if entry and all(part and len(part) <= 63 for part in entry.split(".")):
            domains.add(entry)
    return domains


def local_blocklist_match(url: str, path: Path | None = None) -> str | None:
    """Match an exact listed host or its subdomains using DNS-label boundaries."""
    host = _hostname(url)
    if not host:
        return None
    for domain in _blocklist_domains(path):
        if host == domain or host.endswith("." + domain):
            return domain
    return None


def _safe_browsing_lookup(url: str, api_key: str) -> dict:
    payload = {
        "client": {"clientId": "urlxplain", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": THREAT_TYPES,
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": normalize_url(url)}],
        },
    }
    request = Request(
        f"{GOOGLE_LOOKUP_URL}?key={quote(api_key, safe='')}",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urlopen(request, timeout=4) as response:
            body = json.loads(response.read().decode("utf-8"))
    except (HTTPError, URLError, TimeoutError, OSError, ValueError) as exc:
        # Do not log the exception text: it can contain the API key in the request URL.
        LOGGER.warning("Google Safe Browsing lookup failed (%s)", type(exc).__name__)
        return {"status": "unavailable", "source": "Google Safe Browsing", "threat_types": []}

    matches = body.get("matches", []) if isinstance(body, dict) else []
    if matches:
        types = sorted({str(match.get("threatType", "UNKNOWN")) for match in matches})
        return {"status": "threat", "source": "Google Safe Browsing", "threat_types": types}
    return {"status": "no_known_threat", "source": "Google Safe Browsing", "threat_types": []}


def check_url_reputation(url: str) -> dict:
    """Check the local blocklist first, then Google only when an API key is configured.

    A no-match response is not proof that a URL is safe; callers should still run
    their classifier. Without an API key, this function makes no network requests.
    """
    blocked = local_blocklist_match(url)
    if blocked:
        return {"status": "threat", "source": "Local phishing host blocklist", "threat_types": ["BLOCKLISTED_HOST"], "matched_host": blocked}

    api_key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    if not api_key:
        return {"status": "local_only", "source": "Local phishing host blocklist", "threat_types": []}
    return _safe_browsing_lookup(url, api_key)
