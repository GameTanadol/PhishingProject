from datetime import datetime, timezone
from typing import List, Dict, Any
from urllib.parse import urlparse

import tldextract

from .utils.http import fetch_text
from .utils.text import shannon_entropy, has_homoglyphs, contains_keywords


def _is_ip(host: str) -> bool:
    if not host:
        return False
    try:
        import ipaddress

        ipaddress.ip_address(host)
        return True
    except Exception:
        return False


def _domain_age_days(domain: str) -> int:
    try:
        import whois  # type: ignore

        w = whois.whois(domain)
        created = w.creation_date
        # can be list/datetime/str
        if isinstance(created, list):
            created = created[0]
        if isinstance(created, str):
            try:
                created = datetime.fromisoformat(created)
            except Exception:
                created = None
        if isinstance(created, datetime):
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            now = datetime.now(timezone.utc)
            delta = now - created
            return max(0, delta.days)
    except Exception:
        return -1
    return -1


def run_heuristics(url: str, domain: str, enable_whois: bool = True) -> List[Dict[str, Any]]:
    """Run all heuristics and return list of result dicts with weights."""
    results: List[Dict[str, Any]] = []
    p = urlparse(url)
    host = (p.hostname or "").lower()

    # 1) IP literal in URL (+10)
    hit_ip = _is_ip(host)
    results.append(
        {
            "name": "IP literal in URL",
            "category": "heuristic",
            "hit": hit_ip,
            "weight": 10 if hit_ip else 0,
            "reason": host if hit_ip else None,
        }
    )

    # 2) subdomain depth ≥3 (+10)
    depth = 0
    if not _is_ip(host):
        ext = tldextract.extract(host)
        if ext.subdomain:
            depth = len(ext.subdomain.split("."))
    hit_depth = depth >= 3
    results.append(
        {
            "name": "Deep subdomain (>=3)",
            "category": "heuristic",
            "hit": hit_depth,
            "weight": 10 if hit_depth else 0,
            "reason": f"depth={depth}",
        }
    )

    # 3) very long / high-entropy URL (+15)
    url_no_frag = p._replace(params="", fragment="").geturl()
    long_url = len(url_no_frag) >= 120
    pathq = (p.path or "/") + ("?" + p.query if p.query else "")
    entropy = shannon_entropy(pathq)
    high_entropy = (len(pathq) >= 30 and entropy >= 4.0)
    hit_len_entropy = long_url or high_entropy
    results.append(
        {
            "name": "Long/high-entropy URL",
            "category": "heuristic",
            "hit": hit_len_entropy,
            "weight": 15 if hit_len_entropy else 0,
            "reason": f"len={len(url_no_frag)},entropy={entropy:.2f}",
        }
    )

    # 4) homoglyph/typo (l↔I, rn↔m, 0↔O) (+25)
    homo = has_homoglyphs(host)
    results.append(
        {
            "name": "Homoglyph/typo domain",
            "category": "heuristic",
            "hit": homo,
            "weight": 25 if homo else 0,
            "reason": host if homo else None,
        }
    )

    # 5) WHOIS: domain age <90 days (+15)
    if enable_whois and not _is_ip(domain):
        age_days = _domain_age_days(domain)
        young = 0 <= age_days < 90
        results.append(
            {
                "name": "Young domain (<90d)",
                "category": "heuristic",
                "hit": young,
                "weight": 15 if young else 0,
                "reason": f"age_days={age_days}" if age_days >= 0 else "unknown",
            }
        )
    else:
        results.append(
            {
                "name": "Young domain (<90d)",
                "category": "heuristic",
                "hit": False,
                "weight": 0,
                "reason": "WHOIS disabled" if not enable_whois else "N/A for IP",
            }
        )

    # 6) Lightweight HTML fetch: <form> + keywords (+25)
    text, status, err, _ = fetch_text(url, timeout=12, max_redirects=3, max_bytes=2 * 1024 * 1024, retries=1)
    html_flag = False
    reason = None
    if not err and text:
        has_form = "<form" in text.lower()
        has_kw = contains_keywords(text)
        html_flag = has_form and has_kw
        reason = f"form={has_form},keywords={has_kw}"
    else:
        reason = err or f"HTTP {status}"
    results.append(
        {
            "name": "HTML form + keywords",
            "category": "heuristic",
            "hit": html_flag,
            "weight": 25 if html_flag else 0,
            "reason": reason,
        }
    )

    return results
