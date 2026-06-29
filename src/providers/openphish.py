from typing import Dict, Any
from urllib.parse import urlparse

from ..utils.http import fetch_text
import tldextract


def _url_candidates(url: str):
    # Try both http and https and with/without trailing slash for exact matching
    p = urlparse(url)
    base = p._replace(params="", fragment="").geturl()
    candidates = set()
    for scheme in ("http", "https"):
        u = p._replace(scheme=scheme).geturl()
        candidates.add(u)
        if not u.endswith("/"):
            candidates.add(u + "/")
    # also the original
    candidates.add(base)
    if not base.endswith("/"):
        candidates.add(base + "/")
    return candidates


def check_openphish(url: str, domain: str) -> Dict[str, Any]:
    """Check OpenPhish feed for URL or domain.

    - Exact URL match => +60
    - Domain-only match => +30
    """
    result = {
        "name": "OpenPhish",
        "category": "provider",
        "hit": False,
        "weight": 0,
        "details": {},
    }

    text, status, err, _ = fetch_text(
        "https://openphish.com/feed.txt", timeout=20, max_bytes=10 * 1024 * 1024, retries=1
    )
    if err or not text:
        result["details"] = {"error": err or f"HTTP {status}"}
        return result

    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    feed_set = set(lines)

    exact = False
    for cand in _url_candidates(url):
        if cand in feed_set:
            exact = True
            break

    dom_match = False
    if not exact and domain:
        # Extract domain for each line and compare
        for ln in lines:
            try:
                ext = tldextract.extract(ln)
                ln_dom = (ext.top_domain_under_public_suffix or "").lower()
                if ln_dom and ln_dom == domain.lower():
                    dom_match = True
                    break
            except Exception:
                continue

    result["details"] = {"exact_match": exact, "domain_match": dom_match}
    if exact:
        result["hit"] = True
        result["weight"] = 60
    elif dom_match:
        result["hit"] = True
        result["weight"] = 30
    return result

