import threading
import time
from typing import Dict, Any, Set, List, Tuple
from urllib.parse import urlparse

import tldextract

from ..utils.http import fetch_text

_OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
_CACHE_TTL_SECONDS = 900  # แคช 15 นาที ไม่ต้องโหลดซ้ำทุก candidate
_CACHE_LOCK = threading.Lock()
_FEED_CACHE: Dict[str, Any] = {
    "fetched_at": 0.0,
    "url_set": set(),
    "host_map": {},    # host -> list[raw_url]
    "domain_map": {},  # registrable_domain -> list[raw_url]
    "feed_size": 0,
}

# โดเมน free/shared hosting ไม่ควรนับ domain-level match เพราะคนละเจ้าของกัน
_SHARED_HOSTING_DOMAINS: Set[str] = {
    "appspot.com",
    "azurewebsites.net",
    "blogspot.com",
    "firebaseapp.com",
    "github.io",
    "gitlab.io",
    "herokuapp.com",
    "netlify.app",
    "pages.dev",
    "sites.google.com",
    "vercel.app",
    "web.app",
    "weebly.com",
    "wixsite.com",
    "wordpress.com",
    "workers.dev",
}


def _ensure_scheme(url: str) -> str:
    u = (url or "").strip()
    if u and not u.startswith(("http://", "https://")):
        return f"https://{u}"
    return u


def _normalize_url_key(url: str) -> str:
    """Normalize URL for scheme-agnostic exact matching (lowercase host, no fragment/trailing slash)."""
    p = urlparse(_ensure_scheme(url))
    host = (p.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    port = f":{p.port}" if p.port and p.port not in (80, 443) else ""
    path = (p.path or "").rstrip("/")
    query = f"?{p.query}" if p.query else ""
    return f"{host}{port}{path}{query}"


def _extract_host(url_or_domain: str) -> str:
    p = urlparse(_ensure_scheme(url_or_domain))
    host = (p.hostname or "").lower()
    return host[4:] if host.startswith("www.") else host


def _extract_registrable_domain(url_or_domain: str) -> str:
    if not url_or_domain:
        return ""
    ext = tldextract.extract(url_or_domain)
    dom = getattr(ext, "top_domain_under_public_suffix", "") or getattr(
        ext, "registered_domain", ""
    )
    return (dom or "").lower()


def _load_feed(force_refresh: bool = False) -> Tuple[Dict[str, Any], str]:
    now = time.time()
    with _CACHE_LOCK:
        if (
            not force_refresh
            and _FEED_CACHE["feed_size"] > 0
            and (now - _FEED_CACHE["fetched_at"]) < _CACHE_TTL_SECONDS
        ):
            return _FEED_CACHE, ""

    text, status, err, _ = fetch_text(
        _OPENPHISH_FEED_URL, timeout=20, max_bytes=10 * 1024 * 1024, retries=1
    )
    if err or not text:
        # ถ้าโหลดใหม่ไม่สำเร็จแต่มีแคชเก่าอยู่ ให้ใช้แคชเก่าก่อนเพื่อไม่ให้สะดุด
        with _CACHE_LOCK:
            if _FEED_CACHE["feed_size"] > 0:
                return _FEED_CACHE, ""
        return {}, (err or f"HTTP {status}")

    url_set: Set[str] = set()
    host_map: Dict[str, List[str]] = {}
    domain_map: Dict[str, List[str]] = {}

    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    for ln in lines:
        try:
            key = _normalize_url_key(ln)
            if key:
                url_set.add(key)

            host = _extract_host(ln)
            if host:
                bucket = host_map.setdefault(host, [])
                if len(bucket) < 5:
                    bucket.append(ln)

            reg_dom = _extract_registrable_domain(host or ln)
            if reg_dom:
                bucket = domain_map.setdefault(reg_dom, [])
                if len(bucket) < 5:
                    bucket.append(ln)
        except Exception:
            continue

    with _CACHE_LOCK:
        _FEED_CACHE["fetched_at"] = now
        _FEED_CACHE["url_set"] = url_set
        _FEED_CACHE["host_map"] = host_map
        _FEED_CACHE["domain_map"] = domain_map
        _FEED_CACHE["feed_size"] = len(lines)
        return _FEED_CACHE, ""


def check_openphish(url: str, domain: str) -> Dict[str, Any]:
    """Check OpenPhish feed for URL, host, or registrable domain.

    - Exact URL match => +60
    - Exact Host match => +45
    - Registrable Domain match (excluding shared hosting) => +30
    """
    result: Dict[str, Any] = {
        "name": "OpenPhish",
        "category": "provider",
        "hit": False,
        "weight": 0,
        "details": {},
    }

    try:
        cache, err = _load_feed()
        if err or not cache:
            result["details"] = {"error": err or "Empty OpenPhish feed"}
            return result

        url_key = _normalize_url_key(url)
        target_host = _extract_host(url or domain)
        target_reg_dom = _extract_registrable_domain(domain or target_host)

        exact = bool(url_key and url_key in cache["url_set"])
        host_matches = cache["host_map"].get(target_host, []) if target_host else []
        host_match = bool(host_matches)

        domain_matches: List[str] = []
        domain_match = False
        if (
            not exact
            and not host_match
            and target_reg_dom
            and target_reg_dom not in _SHARED_HOSTING_DOMAINS
        ):
            domain_matches = cache["domain_map"].get(target_reg_dom, [])
            domain_match = bool(domain_matches)

        matched_urls = host_matches if (exact or host_match) else domain_matches

        result["details"] = {
            "exact_match": exact,
            "host_match": host_match,
            "domain_match": domain_match,
            "matched_urls": matched_urls[:5],
            "feed_size": cache["feed_size"],
        }

        if exact:
            result["hit"] = True
            result["weight"] = 60
        elif host_match:
            result["hit"] = True
            result["weight"] = 45
        elif domain_match:
            result["hit"] = True
            result["weight"] = 30
    except Exception as e:
        result["details"] = {"error": str(e)}

    return result