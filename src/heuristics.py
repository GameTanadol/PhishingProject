from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import re
from typing import List, Dict, Any, Optional
from urllib.parse import quote, urlparse

from bs4 import BeautifulSoup
import tldextract

from .utils.http import fetch_json, fetch_text
from .utils.text import (
    KEYWORD_RE,
    has_homoglyphs,
    shannon_entropy,
    strip_html,
)

_HIGH_RISK_TLDS = (
    ".tk", ".ml", ".ga", ".cf", ".gq",
    ".top", ".xyz", ".vip", ".icu", ".click", ".buzz", ".work",
)

_FREE_HOSTING_SUFFIXES = (
    "web.app",
    "firebaseapp.com",
    "pages.dev",
    "workers.dev",
    "netlify.app",
    "vercel.app",
    "github.io",
    "gitlab.io",
    "blogspot.com",
    "wixsite.com",
    "wordpress.com",
    "weebly.com",
    "sites.google.com",
    "000webhostapp.com",
    "herokuapp.com",
    "azurewebsites.net",
)

_THAI_CHAR_RE = re.compile(r"[\u0E00-\u0E7F]")
_EN_WORD_RE = re.compile(r"[a-zA-Z0-9]+")


def _ensure_scheme(url: str) -> str:
    u = (url or "").strip()
    if u and not u.startswith(("http://", "https://")):
        return f"https://{u}"
    return u


def _is_ip(host: str) -> bool:
    if not host:
        return False
    try:
        import ipaddress

        ipaddress.ip_address(host)
        return True
    except Exception:
        return False


def _rdap_age_days(registrable: str) -> int:
    """HTTPS RDAP fallback for domain age (supports .co.th / .th)."""
    endpoints = [f"https://rdap.org/domain/{quote(registrable, safe='.')}"]
    if registrable.endswith(".th"):
        endpoints.insert(
            0, f"https://rdap.thains.co.th/domain/{quote(registrable, safe='.')}"
        )

    for ep in endpoints:
        try:
            data, status, err = fetch_json(
                ep,
                headers={"Accept": "application/rdap+json, application/json"},
                timeout=8,
                retries=0,
            )
            if err or status != 200 or not isinstance(data, dict):
                continue
            for ev in data.get("events") or []:
                if not isinstance(ev, dict):
                    continue
                if str(ev.get("eventAction") or "").lower() == "registration":
                    raw_date = str(ev.get("eventDate") or "").strip()
                    if raw_date:
                        dt = datetime.fromisoformat(raw_date.replace("Z", "+00:00"))
                        if dt.tzinfo is None:
                            dt = dt.replace(tzinfo=timezone.utc)
                        return max(0, (datetime.now(timezone.utc) - dt).days)
        except Exception:
            continue
    return -1


def _domain_age_days(domain: str) -> int:
    """Return domain age in days via WHOIS (8s timeout) with RDAP fallback for .th etc."""
    try:
        ext = tldextract.extract(domain or "")
        registrable = (
            getattr(ext, "top_domain_under_public_suffix", "")
            or getattr(ext, "registered_domain", "")
            or domain
        ).lower()
    except Exception:
        registrable = (domain or "").lower()

    if not registrable:
        return -1

    # ข้าม raw WHOIS สำหรับ .th (THNIC ปฏิเสธ raw socket) แล้วไป RDAP ตรงเลย
    if not registrable.endswith(".th"):
        try:
            import whois  # type: ignore

            executor = ThreadPoolExecutor(max_workers=1)
            try:
                w = executor.submit(whois.whois, registrable).result(timeout=8)
            finally:
                executor.shutdown(wait=False)

            created = getattr(w, "creation_date", None)
            if isinstance(created, list):
                created = created[0] if created else None
            if isinstance(created, str):
                try:
                    created = datetime.fromisoformat(created.replace("Z", "+00:00"))
                except Exception:
                    created = None
            if isinstance(created, datetime):
                if created.tzinfo is None:
                    created = created.replace(tzinfo=timezone.utc)
                return max(0, (datetime.now(timezone.utc) - created).days)
        except Exception:
            pass

    return _rdap_age_days(registrable)


def _estimate_word_count(visible_text: str) -> int:
    """Estimate word count accurately for mixed English + Thai text."""
    en_words = len(_EN_WORD_RE.findall(visible_text))
    thai_chars = len(_THAI_CHAR_RE.findall(visible_text))
    # ภาษาไทยไม่เว้นวรรค เฉลี่ย ~5 ตัวอักษรต่อ 1 คำ
    thai_words = thai_chars // 5
    return max(1, en_words + thai_words)


def _analyze_html_heuristics(html_text: str):
    """Parse HTML via BeautifulSoup and compute form + EN/TH keyword density."""
    soup = BeautifulSoup(html_text, "lxml")
    has_form = bool(soup.find("form") or soup.find("input", {"type": re.compile(r"^password$", re.I)}))

    visible_text = strip_html(html_text)
    matches = KEYWORD_RE.findall(visible_text)
    kw_count = len(matches)
    word_count = _estimate_word_count(visible_text)
    density = kw_count / word_count

    # เกณฑ์ v1.4/v1.5: ต้องเจอคำฟิชชิ่ง >= 3 คำ และ density >= 0.2%
    kw_dense = kw_count >= 3 and density >= 0.002
    return has_form, kw_dense, kw_count, density


def run_heuristics(
    url: str,
    domain: str,
    enable_whois: bool = True,
    html: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Run all heuristics and return list of result dicts with weights."""
    results: List[Dict[str, Any]] = []
    normalized_url = _ensure_scheme(url)
    p = urlparse(normalized_url)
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

    # 2) Subdomain depth >= 3 (excluding leading www.) (+10)
    depth = 0
    if host and not hit_ip:
        ext = tldextract.extract(host)
        sub = (ext.subdomain or "").lower()
        if sub == "www":
            sub = ""
        elif sub.startswith("www."):
            sub = sub[4:]
        if sub:
            depth = len([part for part in sub.split(".") if part])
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

    # 3) Very long / high-entropy URL (+15)
    url_no_frag = p._replace(params="", fragment="").geturl()
    long_url = len(url_no_frag) >= 120
    pathq = (p.path or "/") + ("?" + p.query if p.query else "")
    entropy = shannon_entropy(pathq)
    high_entropy = len(pathq) >= 30 and entropy >= 4.0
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

    # 4) Homoglyph/typo domain (+25)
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

    # 5) WHOIS/RDAP: domain age < 90 days (+15)
    if enable_whois and domain and not _is_ip(domain):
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

    # 6) HTML form + EN/TH keyword density (BeautifulSoup) (+25)
    text = html
    err = None
    status = None
    if text is None:
        text, status, err, _ = fetch_text(
            normalized_url,
            timeout=12,
            max_redirects=3,
            max_bytes=2 * 1024 * 1024,
            retries=1,
        )

    html_flag = False
    reason = None
    if not err and text:
        try:
            has_form, kw_dense, kw_count, density = _analyze_html_heuristics(text)
            html_flag = has_form and kw_dense
            reason = (
                f"form={has_form},kw_count={kw_count},"
                f"density={density:.4f},kw_dense={kw_dense}"
            )
        except Exception as e:
            reason = f"parse_error: {e}"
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

    # 7) Free hosting / high-risk TLD (+10)
    is_free_host = any(
        host == suf or host.endswith(f".{suf}") for suf in _FREE_HOSTING_SUFFIXES
    )
    is_risky_tld = any(host.endswith(tld) for tld in _HIGH_RISK_TLDS)
    hit_hosting_tld = is_free_host or is_risky_tld
    results.append(
        {
            "name": "Free hosting / high-risk TLD",
            "category": "heuristic",
            "hit": hit_hosting_tld,
            "weight": 10 if hit_hosting_tld else 0,
            "reason": (
                "free_hosting"
                if is_free_host
                else ("high_risk_tld" if is_risky_tld else None)
            ),
        }
    )

    return results