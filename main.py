import json
import os
import re
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Set
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

from src.normalize import normalize_url
from src.providers.vt import check_vt_url
from src.providers.otx import check_otx_domain
from src.providers.openphish import check_openphish
from src.providers.safebrowsing import check_safe_browsing_v4
from src.providers.urlhaus import check_urlhaus_host
from src.providers.urlscan import search_urlscan_domain, submit_to_urlscan
from src.providers.phishstats import check_phishstats_url
from src.providers.scumware import check_scumware_url
from src.providers.phishtank import check_phishtank_url
from src.providers.ipqualityscore import check_ipqs_url
from src.providers.threatfox import check_threatfox_domain
from src.heuristics import run_heuristics
from src.scoring import compute_score_v2, compute_score_v3, aggregate_provider_score
from src.advanced_analysis import comprehensive_analysis, calculate_visual_similarity
from src.ml_enhancement import enhanced_phishing_detection
from src.discovery import discover_domains
from src.utils.http import fetch_text, fetch_json
from src.utils.login_scanner import scan_login_paths
from src.utils.favicon import get_favicon_hash
from src.utils.text import strip_html, tokenize_words, jaccard_similarity, extract_title, KEYWORD_RE
from urllib.parse import urlparse
from bs4 import BeautifulSoup
import socket
import ssl
import contextlib


def _import_whois_available() -> bool:
    try:
        import whois  # noqa: F401

        return True
    except Exception:
        return False


def _brand_label(domain: str) -> str:
    try:
        import tldextract

        ext = tldextract.extract(domain)
        return (ext.domain or "").lower()
    except Exception:
        return domain.split(".")[0].lower()


def _has_brand_token(domain: str, brand_label: str) -> bool:
    """True if the brand label appears as an exact substring in the domain.

    urlscan/CT searches can surface domains that merely *reference* the brand
    (in a page body or redirect) but are unrelated to it (e.g.
    "fourriversmirco.com" for a lazada search). Those are not clones — keep a
    urlscan-sourced domain only when the brand name is literally in it.
    typo/CT-derived candidates are brand-derived by construction, so this
    filter is applied only to urlscan-sourced domains.
    """
    if not brand_label:
        return False
    return brand_label in (domain or "").lower()


FREE_HOSTING_SUFFIXES = (
    ".vercel.app",
    ".netlify.app",
    ".github.io",
    ".web.app",
    ".firebaseapp.com",
    ".pages.dev",
    ".herokuapp.com",
    ".azurewebsites.net",
    ".000webhostapp.com",
    ".wixsite.com",
    ".weebly.com",
    ".wordpress.com",
    ".blogspot.com",
)


def _resolve_ip(domain: str) -> Optional[str]:
    try:
        info = socket.getaddrinfo(domain, 443, proto=socket.IPPROTO_TCP)
        if not info:
            return None
        # Return first IP
        return info[0][4][0]
    except Exception:
        return None


def _registrable(host: str) -> str:
    """Registrable domain (e.g. www.foo.co.uk -> foo.co.uk), lowercased."""
    try:
        import tldextract
        ext = tldextract.extract(host or "")
        return (ext.top_domain_under_public_suffix or host or "").lower()
    except Exception:
        return (host or "").lower()


def _redirect_final_host(url: str, timeout: float = 6.0) -> Optional[str]:
    """Follow redirects and return the final hostname (never raises).

    Used to detect link-cloaking: a typo/clone domain that 301/302s out to a
    different host (URL shortener, random domain) instead of serving content.
    """
    import requests
    try:
        resp = requests.get(
            url,
            timeout=timeout,
            allow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0 (compatible; PhishScan/1.2)"},
        )
        return (urlparse(resp.url).hostname or "").lower() or None
    except Exception:
        return None


_META_REFRESH_RE = re.compile(
    r'<meta[^>]+http-equiv=["\']?refresh["\']?[^>]*content=["\'][^;]*;\s*url=([^"\'>]+)',
    re.IGNORECASE,
)
_JS_LOCATION_RE = re.compile(
    r'(?:window\.)?location(?:\.href)?\s*(?:=|\.replace\(|\.assign\()\s*["\']([^"\']+)',
    re.IGNORECASE,
)


def _static_redirect_target(html: str, base_url: str) -> Optional[str]:
    """Parse client-side redirect target from meta-refresh / JS location writes.

    Parking and affiliate pages rarely use HTTP 301/302 — they render a stub
    page and bounce the visitor via <meta refresh> or `location.href =` JS,
    which `requests` (HTTP-only) never sees. Cheap regex pass before paying
    for a real browser.
    """
    if not html:
        return None
    from urllib.parse import urljoin

    m = _META_REFRESH_RE.search(html)
    if not m:
        m = _JS_LOCATION_RE.search(html)
    if not m:
        return None
    target = m.group(1).strip()
    if not target:
        return None
    try:
        resolved = urljoin(base_url, target)
        return (urlparse(resolved).hostname or "").lower() or None
    except Exception:
        return None


def _looks_suspicious_for_browser_check(html: str, cand_registrable: str) -> bool:
    """Heuristic gate for the expensive Playwright fallback.

    Only pay for a real browser when the static page looks like a stub
    (parking/affiliate bounce) that static parsing failed to resolve: thin
    body text relative to script content, or an explicit parked marker.
    """
    if not html:
        return True  # empty fetch — worth a real browser look
    text_lc = html.lower()
    if _is_parked_domain(text_lc):
        return True
    script_count = text_lc.count("<script")
    body_text_len = len(strip_html(html))
    if script_count >= 3 and body_text_len < 500:
        return True
    # Near-empty body with any script at all — cloaking landers are often a
    # single fingerprint/redirect script and nothing else (no visible text).
    if script_count >= 1 and body_text_len < 100:
        return True
    return False


def _browser_redirect_final_host(url: str, timeout_ms: int = 15000) -> Optional[str]:
    """Render the page in headless Chromium and return the final hostname.

    Fallback for JS-driven redirect chains (obfuscated bounce scripts,
    multi-hop ad networks) that static regex parsing can't follow. Only
    called for candidates that already look suspicious — real browser
    launches are too slow to run on every candidate.
    """
    try:
        from playwright.sync_api import sync_playwright
    except Exception:
        return None
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            try:
                page = browser.new_page(
                    user_agent="Mozilla/5.0 (compatible; PhishScan/1.2)"
                )
                page.goto(url, timeout=timeout_ms, wait_until="load")
                # Give delayed JS redirects (setTimeout bounce) a window to fire.
                page.wait_for_timeout(4000)
                final_url = page.url
            finally:
                browser.close()
        return (urlparse(final_url).hostname or "").lower() or None
    except Exception:
        return None


def _tls_meta(domain: str, timeout: float = 5.0) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
        issuer = cert.get("issuer")
        not_before = cert.get("notBefore")
        out["issuer"] = issuer
        out["not_before"] = not_before
        # Compute age days if possible
        try:
            from datetime import datetime, timezone

            # Example format: 'Jan  1 00:00:00 2025 GMT'
            if not_before:
                nb = datetime.strptime(not_before, "%b %d %H:%M:%S %Y %Z")
                age = datetime.now(timezone.utc) - nb
                out["age_days"] = max(0, age.days)
        except Exception:
            pass
    except Exception as e:
        out["error"] = str(e)
    return out


def _is_free_hosting(domain: str) -> bool:
    d = (domain or "").lower()
    return any(d.endswith(suf) for suf in FREE_HOSTING_SUFFIXES)


PARKING_HOSTS = (
    "godaddy.com", "sedo.com", "afternic.com", "dan.com",
    "hugedomains.com", "bodis.com", "parkingcrew.net",
)

PARKED_DOMAIN_MARKERS = [
    "domain is parked",
    "this domain is for sale",
    "buy this domain",
    "domain for sale",
    "- for sale",
    "the domain name",
    "is for sale",
    "parked free",
    "parked by",
    "courtesy of godaddy",
    "this web page is parked",
    "related searches",
]


def _is_parked_domain(text_lc: str) -> bool:
    """Detect generic domain-parking / for-sale landing pages.

    These reuse templated content that can coincidentally contain
    phishing-style keywords (e.g. "secure", "payment" ad placeholders) and a
    search form, which would otherwise be mistaken for a phishing form.
    """
    if not text_lc:
        return False
    return any(marker in text_lc for marker in PARKED_DOMAIN_MARKERS)


def _hotlinks_official_assets(html: str, official_host: str) -> bool:
    if not html or not official_host:
        return False
    h = html.lower()
    host = official_host.lower()
    # Look for src/href referencing the official host
    return (f"//{host}/" in h) or (f"://{host}/" in h)


def _parse_forms(html: str) -> Dict[str, bool]:
    """Parse actual <form> elements instead of a raw '<form' substring match.

    A raw substring hit fires on any literal text containing "<form" (e.g. a
    code sample, a comment, an escaped string in inline JS) without an actual
    form existing. Parsing distinguishes a real form from one that also
    carries a password field, which is the stronger phishing signal.
    """
    result = {"has_form": False, "has_password_field": False}
    if not html:
        return result
    try:
        soup = BeautifulSoup(html, "lxml")
    except Exception:
        return result
    forms = soup.find_all("form")
    result["has_form"] = bool(forms)
    if soup.find("input", {"type": "password"}):
        result["has_password_field"] = True
    return result


def _whois_age_days(domain: str) -> Optional[int]:
    try:
        import whois  # type: ignore

        # WHOIS records exist at the registrable-domain level, not per
        # subdomain. Strip subdomains (e.g. www.sosecure.co.th -> sosecure.co.th)
        # so multi-label TLDs like .co.th resolve correctly.
        try:
            import tldextract
            ext = tldextract.extract(domain)
            registrable = ext.top_domain_under_public_suffix or domain
        except Exception:
            registrable = domain

        w = whois.whois(registrable)
        created = w.creation_date
        if isinstance(created, list):
            created = created[0]
        from datetime import datetime, timezone

        if isinstance(created, str):
            try:
                created = datetime.fromisoformat(created)
            except Exception:
                created = None
        if isinstance(created, datetime):
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            now = datetime.now(timezone.utc)
            return max(0, (now - created).days)
        # WHOIS gave no creation date (e.g. THNIC refuses socket whois) —
        # fall back to RDAP over HTTPS.
        return _rdap_age_days(registrable)
    except Exception:
        try:
            import tldextract
            ext = tldextract.extract(domain)
            registrable = ext.top_domain_under_public_suffix or domain
        except Exception:
            registrable = domain
        return _rdap_age_days(registrable)


def _rdap_age_days(registrable: str) -> Optional[int]:
    """Get domain age via RDAP (HTTPS) — fallback when WHOIS socket fails."""
    try:
        from datetime import datetime, timezone
        resp, status, err = fetch_json(
            f"https://rdap.org/domain/{registrable}", timeout=12
        )
        if err or not isinstance(resp, dict):
            return None
        events = resp.get("events") or []
        for ev in events:
            if ev.get("eventAction") == "registration":
                date_str = ev.get("eventDate")
                if not date_str:
                    return None
                created = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
                if created.tzinfo is None:
                    created = created.replace(tzinfo=timezone.utc)
                now = datetime.now(timezone.utc)
                return max(0, (now - created).days)
        return None
    except Exception:
        return None


def _dns_blocklist_check(domain: str) -> bool:
    """Query Quad9 + Spamhaus DBL via DNS — no API key required.

    Quad9 (9.9.9.9) returns NXDOMAIN for blocked domains.
    Spamhaus DBL: <domain>.dbl.spamhaus.org → A record exists if listed.
    Returns True if either blocklist flags the domain.
    """
    import dns.resolver

    # Quad9: resolve via 9.9.9.9; blocked domains return NXDOMAIN/SERVFAIL
    try:
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = ["9.9.9.9"]
        resolver.timeout = 5
        resolver.lifetime = 5
        resolver.resolve(domain, "A")
        quad9_blocked = False
    except dns.resolver.NXDOMAIN:
        quad9_blocked = True
    except dns.resolver.NoAnswer:
        quad9_blocked = False
    except Exception:
        quad9_blocked = False

    if quad9_blocked:
        return True

    # Spamhaus DBL: <domain>.dbl.spamhaus.org returns A if listed
    try:
        resolver2 = dns.resolver.Resolver(configure=False)
        resolver2.nameservers = ["8.8.8.8"]
        resolver2.timeout = 5
        resolver2.lifetime = 5
        dbl_query = f"{domain}.dbl.spamhaus.org"
        answers = resolver2.resolve(dbl_query, "A")
        # Any A record in 127.0.1.x = listed
        for rdata in answers:
            if str(rdata).startswith("127.0.1."):
                return True
    except Exception:
        pass

    return False


def _provider_checks(
    url: str,
    domain: str,
    vt_key: str,
    otx_key: str,
    sb_key: str,
    phishtank_key: str = "",
    ipqs_key: str = "",
    threatfox_key: str = "",
) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    # VirusTotal
    print(f"      🔍 ตรวจสอบ VirusTotal...")
    try:
        results.append(check_vt_url(url, vt_key))
    except Exception as e:
        results.append({
            "name": "VirusTotal",
            "category": "provider",
            "hit": False,
            "weight": 0,
            "details": {"error": str(e)},
        })
    # OTX (domain)
    print(f"      🔍 ตรวจสอบ OTX...")
    try:
        results.append(check_otx_domain(domain, otx_key))
    except Exception as e:
        results.append({
            "name": "OTX",
            "category": "provider",
            "hit": False,
            "weight": 0,
            "details": {"error": str(e)},
        })
    # OpenPhish (url)
    print(f"      🔍 ตรวจสอบ OpenPhish...")
    try:
        results.append(check_openphish(url, domain))
    except Exception as e:
        results.append({
            "name": "OpenPhish",
            "category": "provider",
            "hit": False,
            "weight": 0,
            "details": {"error": str(e)},
        })
    # Google Safe Browsing (url)
    print(f"      🔍 ตรวจสอบ Google Safe Browsing...")
    try:
        results.append(check_safe_browsing_v4(url, sb_key))
    except Exception as e:
        results.append({
            "name": "Google Safe Browsing",
            "category": "provider",
            "hit": False,
            "weight": 0,
            "details": {"error": str(e)},
        })
    # URLhaus (domain)
    print(f"      🔍 ตรวจสอบ URLhaus...")
    try:
        results.append(check_urlhaus_host(domain))
    except Exception as e:
        results.append({
            "name": "URLhaus",
            "category": "provider",
            "hit": False,
            "weight": 0,
            "details": {"error": str(e)},
        })
    
    # PhishStats (url) - FREE
    print(f"      🔍 ตรวจสอบ PhishStats...")
    try:
        results.append(check_phishstats_url(url))
    except Exception as e:
        results.append({
            "name": "PhishStats",
            "category": "provider",
            "hit": False,
            "weight": 0,
            "details": {"error": str(e)},
        })
    
    # SCUMWARE (url) - FREE
    print(f"      🔍 ตรวจสอบ SCUMWARE...")
    try:
        results.append(check_scumware_url(url))
    except Exception as e:
        results.append({
            "name": "SCUMWARE",
            "category": "provider",
            "hit": False,
            "weight": 0,
            "details": {"error": str(e)},
        })

    # PhishTank (url) - FREE (optional key for higher limits)
    print(f"      🔍 ตรวจสอบ PhishTank...")
    try:
        results.append(check_phishtank_url(url, phishtank_key))
    except Exception as e:
        results.append({
            "name": "PhishTank",
            "category": "provider",
            "hit": False,
            "weight": 0,
            "details": {"error": str(e)},
        })

    # IPQualityScore (url) - requires API key
    print(f"      🔍 ตรวจสอบ IPQualityScore...")
    try:
        results.append(check_ipqs_url(url, ipqs_key))
    except Exception as e:
        results.append({
            "name": "IPQualityScore",
            "category": "provider",
            "hit": False,
            "weight": 0,
            "details": {"error": str(e)},
        })

    # ThreatFox (domain) - optional key
    print(f"      🔍 ตรวจสอบ ThreatFox...")
    try:
        results.append(check_threatfox_domain(domain, threatfox_key))
    except Exception as e:
        results.append({
            "name": "ThreatFox",
            "category": "provider",
            "hit": False,
            "weight": 0,
            "details": {"error": str(e)},
        })

    return results


def _extra_brand_heuristics(candidate_domain: str, candidate_text: str, brand_label: str, official_text: str) -> List[Dict[str, Any]]:
    extras: List[Dict[str, Any]] = []

    # Heuristic: brand keyword in domain with dynamic suspicious words
    dom = (candidate_domain or "").lower()
    has_brand = brand_label in dom if brand_label else False
    
    # Dynamic suspicious keywords extraction from official site content
    suspicious_tokens = set()
    if official_text:
        # Extract common phishing-related keywords from official site
        official_lower = official_text.lower()
        
        # Common phishing patterns
        phishing_patterns = [
            "login", "signin", "sign-in", "log-in", "log in",
            "secure", "security", "verify", "verification", 
            "account", "profile", "dashboard", "portal",
            "support", "help", "assistance", "service",
            "update", "upgrade", "renew", "expire", "expired",
            "reset", "password", "change", "modify",
            "wallet", "payment", "pay", "billing", "invoice",
            "auth", "authentication", "authorize", "access",
            "confirm", "confirmation", "validate", "validation",
            "suspended", "blocked", "locked", "restricted",
            "urgent", "immediate", "action required", "verify now"
        ]
        
        # Find which patterns appear in official site
        for pattern in phishing_patterns:
            if pattern in official_lower:
                suspicious_tokens.add(pattern)
        
        # Also extract from common form fields and buttons
        import re
        form_patterns = re.findall(r'<input[^>]*name=["\']([^"\']*)["\'][^>]*>', official_lower)
        button_patterns = re.findall(r'<button[^>]*>([^<]*)</button>', official_lower)
        
        for pattern in form_patterns + button_patterns:
            if any(phish_word in pattern for phish_word in ["login", "sign", "verify", "submit", "continue"]):
                suspicious_tokens.add(pattern.strip())
    
    # Fallback to basic suspicious tokens if no official content
    if not suspicious_tokens:
        suspicious_tokens = {"login", "secure", "verify", "account", "support", "update", "reset", "wallet", "pay", "signin", "auth"}
    
    has_bad_kw = any(tok in dom for tok in suspicious_tokens)
    hit_brand_kw = has_brand and has_bad_kw
    
    # Show which suspicious tokens were found
    found_tokens = [tok for tok in suspicious_tokens if tok in dom]
    
    extras.append({
        "name": "Brand + dynamic suspicious keywords in domain",
        "category": "heuristic",
        "hit": hit_brand_kw,
        "weight": 15 if hit_brand_kw else 0,
        "reason": f"{dom} (found: {', '.join(found_tokens)})" if hit_brand_kw else None,
    })

    # Heuristic: content similarity with official site
    try:
        off_txt = strip_html(official_text or "")
        cand_txt = strip_html(candidate_text or "")
        off_tokens = set(tokenize_words(off_txt))
        cand_tokens = set(tokenize_words(cand_txt))
        sim = jaccard_similarity(off_tokens, cand_tokens)
    except Exception:
        sim = 0.0
    weight = 0
    if sim >= 0.6:
        weight = 25
    elif sim >= 0.35:
        weight = 12
    extras.append({
        "name": "Brand content similarity",
        "category": "heuristic",
        "hit": weight > 0,
        "weight": weight,
        "reason": f"jaccard={sim:.2f}",
    })

    return extras


def main():
    started_at = datetime.now(timezone.utc).isoformat()
    
    print("🚀 เริ่มต้นระบบตรวจจับเว็บไซต์ฟิชชิ่ง")
    print("=" * 50)

    # Prompt the user for the official brand URL
    try:
        user_input = input("🔗 กรุณาใส่ URL ของแบรนด์ที่ต้องการตรวจสอบ: ").strip()
    except EOFError:
        user_input = ""
    if not user_input:
        # Still write an empty results file for consistency
        with open("results.json", "w", encoding="utf-8") as f:
            json.dump({"error": "no input"}, f, ensure_ascii=False, indent=2)
        return

    # Normalize the input URL (lowercase, scheme, IDN->punycode)
    try:
        official_url, official_domain = normalize_url(user_input)
    except Exception as e:
        with open("results.json", "w", encoding="utf-8") as f:
            json.dump({"error": f"normalization failed: {e}"}, f, ensure_ascii=False, indent=2)
        return

    brand_label = _brand_label(official_domain)

    # Load API keys strictly from environment (do not prompt)
    vt_key = os.getenv("VT_API_KEY", "").strip()
    otx_key = os.getenv("OTX_API_KEY", "").strip()
    sb_key = os.getenv("SAFE_BROWSING_API_KEY", "").strip()
    urlscan_key = os.getenv("URLSCAN_API_KEY", "").strip()
    phishtank_key = os.getenv("PHISHTANK_API_KEY", "").strip()
    ipqs_key = os.getenv("IPQS_API_KEY", "").strip()
    threatfox_key = os.getenv("THREATFOX_API_KEY", "").strip()

    enable_whois = _import_whois_available()

    # Fetch official site text once (for similarity)
    print(f"🔍 กำลังดึงข้อมูลจากเว็บไซต์หลัก: {official_domain}")
    official_text, _, _, _ = fetch_text(official_url, timeout=15, max_bytes=2 * 1024 * 1024, retries=1)
    official_text = official_text or ""
    print("✅ ดึงข้อมูลเว็บไซต์หลักเสร็จแล้ว")

    # Hash the official favicon once. Candidates whose favicon is byte-identical
    # are flagged as brand clones.
    official_favicon_hash = get_favicon_hash(official_url, official_text)

    # Discover candidate phishing/clone websites
    print(f"🔎 กำลังค้นหาโดเมนที่น่าสงสัยสำหรับ: {official_domain}")
    
    candidates = []
    discovery_info = {}
    
    try:
        # Use new comprehensive discovery system
        try:
            discovery_results = discover_domains(official_domain, offline_mode=False)
        except Exception as e:
            print(f"⚠️ Online discovery failed: {e}")
            print("🔄 Switching to offline mode...")
            discovery_results = discover_domains(official_domain, offline_mode=True)
        
        # Only add domains that actually exist (from dns_analysis)
        dns_analysis = discovery_results.get('dns_analysis', [])

        # Registrable form of the official domain (e.g. www.scb.co.th -> scb.co.th)
        # so we can drop the brand's own domain and its subdomains from the
        # candidate list — those are not phishing clones.
        try:
            import tldextract
            _off_ext = tldextract.extract(official_domain)
            official_registrable = (_off_ext.top_domain_under_public_suffix or official_domain).lower()
        except Exception:
            official_registrable = official_domain.lower()

        seen_dns_domains = set()
        for domain_info in dns_analysis:
            domain = domain_info.get('domain', '')
            dns_resolution = domain_info.get('dns_resolution', {})

            # Skip duplicates (dns_analysis may list the same domain multiple times)
            if not domain or domain in seen_dns_domains:
                continue

            # Skip the official brand domain itself and any of its subdomains
            # (e.g. www.scb.co.th, api.scb.co.th) — they share the registrable
            # domain and are legitimate, not clones.
            try:
                import tldextract
                _cand_ext = tldextract.extract(domain)
                cand_registrable = (_cand_ext.top_domain_under_public_suffix or domain).lower()
            except Exception:
                cand_registrable = domain.lower()
            if cand_registrable == official_registrable:
                seen_dns_domains.add(domain)
                continue

            # Only include domains that actually resolve
            if dns_resolution.get('resolves', False):
                seen_dns_domains.add(domain)
                # Determine source based on domain characteristics
                source = "unknown"
                if domain in discovery_results.get('typo_variations', []):
                    source = "typo_squatting"
                elif domain in discovery_results.get('ai_variations', []):
                    source = "ai_powered"
                elif domain in discovery_results.get('advanced_patterns', []):
                    source = "advanced_patterns"
                elif domain in discovery_results.get('ml_patterns', []):
                    source = "ml_enhanced"
                elif any(d.get('domain') == domain for d in discovery_results.get('certificate_domains', [])):
                    source = "certificate_transparency"
                elif any(d.get('domain') == domain for d in discovery_results.get('urlscan_domains', [])):
                    source = "urlscan"

                # typo/CT/AI/pattern sources are brand-derived by construction.
                # urlscan- or unknown-sourced domains only made it here because a
                # scanned page referenced the brand — keep them only when the
                # brand name is literally in the domain, else drop as noise
                # (e.g. "fourriversmirco.com" for a lazada search).
                if source in ("urlscan", "unknown"):
                    if not _has_brand_token(domain, brand_label):
                        seen_dns_domains.add(domain)
                        continue

                # Extract real proxy/anonymizer flag from geolocation data
                geo_data = domain_info.get('geolocation_analysis', {}).get('geolocation_data', [])
                proxy_hosting = any(g.get('is_proxy') for g in geo_data)

                candidates.append({
                    "domain": domain,
                    "source": source,
                    "suspicious_score": domain_info.get('suspicious_score', 0),
                    "risk_level": domain_info.get('risk_level', 'MINIMAL'),
                    "ml_score": domain_info.get('ml_score', 0),
                    "historical_score": domain_info.get('historical_score', 0),
                    "geolocation_score": domain_info.get('geolocation_score', 0),
                    "proxy_hosting": proxy_hosting,
                    "dns_resolves": True,
                    "ip_addresses": dns_resolution.get('ip_addresses', [])
                })
        
        discovery_info = discovery_results
        
    except Exception as e:
        print(f"⚠️ ระบบค้นหาแบบครอบคลุมล้มเหลว: {e}")
        print("🔄 ใช้ระบบค้นหาแบบเดิม...")
        # Fallback to basic discovery
        discovery_info = {"candidates": []}
        candidates = discovery_info.get("candidates", [])
    
    # Optional: urlscan search to surface additional observed domains
    if urlscan_key:
        try:
            us = search_urlscan_domain(official_domain, urlscan_key)
            if isinstance(us, dict):
                details = us.get("details", {})
                discovery_info.setdefault("providers", {})["urlscan"] = details
                sample_urls = details.get("sample_urls") or []
                # Incorporate domains from sample URLs
                seen_domains = {c.get("domain") for c in candidates}
                for u in sample_urls:
                    try:
                        h = urlparse(u).hostname or ""
                        if not h or h == official_domain or h in seen_domains:
                            continue
                        # Only keep registered domain level
                        import tldextract

                        ext = tldextract.extract(h)
                        reg = (ext.top_domain_under_public_suffix or h).lower()
                        if reg and reg != official_domain and reg not in seen_domains:
                            # urlscan results must actually reference the brand
                            # by name — drop unrelated domains that only appeared
                            # in a scanned page.
                            if not _has_brand_token(reg, brand_label):
                                continue
                            # DNS check is mandatory - only add domains that actually exist
                            if _resolve_ip(reg):
                                candidates.append({
                                    "domain": reg, 
                                    "source": "urlscan",
                                    "dns_resolves": True,
                                    "ip_addresses": [_resolve_ip(reg)]
                                })
                                seen_domains.add(reg)
                    except Exception:
                        continue
        except Exception:
            pass
    
    # แสดงจำนวนโดเมนทั้งหมดหลังจากค้นหาข้อมูลเพิ่มเติมแล้ว
    print(f"📋 พบโดเมนที่น่าสงสัยทั้งหมด {len(candidates)} โดเมน")
    print(f"\n🔍 กำลังตรวจสอบโดเมน {len(candidates)} โดเมน...")
    results: List[Dict[str, Any]] = []
    live_count = 0
    for i, cand in enumerate(candidates, 1):
        cand_domain = cand.get("domain")
        source = cand.get("source")
        if not cand_domain:
            continue
        cand_url = f"https://{cand_domain}/"
        # DNS
        ip = _resolve_ip(cand_domain)

        # Fetch candidate — capture final URL after redirects so we can
        # detect off-host redirect without a second HTTP round-trip.
        cand_text, status_code, fetch_err, fetch_final_url = fetch_text(
            cand_url, timeout=12, max_redirects=3, max_bytes=2 * 1024 * 1024, retries=1
        )
        cand_text = cand_text or ""

        # Liveness: is the site actually reachable over HTTP?
        # Reachable = fetch succeeded with no transport error and a non-error
        # status code (2xx/3xx). DNS may resolve while the site is dead
        # (parked, timed out, refused, SSL failure) — flag that explicitly.
        dns_resolves = bool(ip)
        http_reachable = (
            fetch_err is None
            and status_code is not None
            and 200 <= status_code < 400
        )
        liveness = {
            "dns_resolves": dns_resolves,
            "http_status": status_code,
            "http_reachable": http_reachable,
            "fetch_error": fetch_err,
        }

        # Skip sites that cannot actually be reached over HTTP. A dead/parked
        # domain (DNS resolves but no live page) is not an active phishing
        # threat, so we drop it entirely instead of scoring it — and never
        # log it as "checking" since it was never actually reachable.
        if not http_reachable:
            continue

        # Skip parked / for-sale domains entirely. A domain that just redirects
        # to a GoDaddy/Sedo/Afternic for-sale lander (or serves a generic
        # parking template) is not an active phishing site — drop it like a dead
        # domain instead of scoring its registration age. Detected either by the
        # parking page markers in the body or by a redirect to a known parking
        # host.
        text_lc_early = cand_text.lower()
        redirected_to_parking = any(h in text_lc_early for h in PARKING_HOSTS)
        if _is_parked_domain(text_lc_early) or redirected_to_parking:
            continue

        live_count += 1
        print(f"  [{live_count}] ตรวจสอบ: {cand_domain}")

        # Optional: submit to urlscan
        urlscan_info = None
        if urlscan_key:
            try:
                urlscan_info = submit_to_urlscan(cand_url, urlscan_key)
            except Exception:
                urlscan_info = None

        # Login-path scan: probe common login/auth paths for a live
        # credential-harvesting form (password input). Domain already passed
        # the liveness filter above, so this only scans reachable sites.
        # Run before provider checks so path discovery comes first.
        print(f"    🔐 ตรวจสอบ login paths...")
        login_scan = scan_login_paths(cand_url)
        login_form_found = bool(login_scan.get("found", False))
        if login_form_found:
            print(f"      ⚠️ พบ login form ที่: {', '.join(login_scan.get('urls_hit', []) or login_scan.get('paths_hit', []))}")

        # Favicon hash comparison: a byte-identical favicon means the candidate
        # copied the official brand's icon — strong clone signal.
        print(f"    🖼️  ตรวจสอบ favicon...")
        cand_favicon_hash = get_favicon_hash(cand_url, cand_text)
        favicon_match = (
            official_favicon_hash is not None
            and cand_favicon_hash is not None
            and cand_favicon_hash == official_favicon_hash
        )
        if favicon_match:
            print(f"      ⚠️ favicon ตรงกับเว็บหลัก (ก็อปแบรนด์)")

        # Redirect-off-host detection (link cloaking): a typo/clone domain that
        # 301/302s out to a different registrable host (URL shortener, random
        # domain) instead of serving its own content is a strong phishing
        # pattern. A redirect to the official brand's own domain is legitimate
        # (e.g. paypal.dev -> developer.paypal.com) and not flagged.
        print(f"    🔀 ตรวจสอบ redirect...")
        # Use final URL captured during fetch — no extra HTTP round-trip needed.
        final_host = (urlparse(fetch_final_url).hostname or "").lower() or None
        # If fetch_final_url == cand_url the server didn't redirect; fall back
        # to _redirect_final_host only when fetch gave us no redirect info
        # (i.e. fetch itself errored and we got no final URL movement).
        if fetch_final_url == cand_url and fetch_err is None:
            # No redirect happened during fetch — check deeper via requests
            # (fetch stops at max_redirects=3; catch chains beyond that).
            deeper_host = _redirect_final_host(cand_url)
            if deeper_host and deeper_host != (urlparse(cand_url).hostname or "").lower():
                final_host = deeper_host

        # cand_text is the body of whatever host the HTTP layer landed on
        # (may already be a redirected host, e.g. a URL-shortener bounce
        # page). That page can itself carry a client-side redirect to the
        # *real* target (multi-hop: typo-domain -> shortener -> affiliate),
        # so always check it for meta-refresh / JS location writes rather
        # than only when the HTTP layer saw no movement at all.
        cand_host_lc = (urlparse(cand_url).hostname or "").lower()
        current_host_lc = final_host or cand_host_lc
        static_target = _static_redirect_target(cand_text, fetch_final_url or cand_url)
        if static_target and static_target != current_host_lc:
            final_host = static_target
        elif _looks_suspicious_for_browser_check(cand_text, cand_domain):
            # Static parsing found nothing but the page still looks like a
            # stub/bounce page — pay for a real browser render, starting
            # from the original candidate URL so the browser follows the
            # full chain itself.
            print(f"      🌐 ตรวจสอบ redirect ด้วย browser จริง (สงสัยว่าเป็น JS redirect)...")
            browser_host = _browser_redirect_final_host(cand_url)
            if browser_host and browser_host != cand_host_lc:
                final_host = browser_host

        final_registrable = _registrable(final_host) if final_host else ""
        cand_registrable = _registrable(cand_domain)
        official_reg = _registrable(official_domain)
        redirect_off_host = bool(
            final_registrable
            and final_registrable != cand_registrable
            and final_registrable != official_reg
        )
        # Per operator decision: a candidate that redirects off to any other
        # registrable domain (affiliate bounce, parking marketplace, ad
        # network) is not serving brand-impersonating content itself — drop
        # it from the report entirely instead of scoring it. Redirects to
        # the official brand domain stay (off_host is False for those).
        if redirect_off_host:
            print(f"      ⏭️  redirect ออกนอก host -> {final_host} — ตัดออกจากผลลัพธ์")
            continue

        # Parking marketplace destination missed by the early body-marker
        # check (e.g. an empty JS shell that bounces to afternic.com once
        # rendered) — same-registrable redirects can still land here.
        if final_host and any(ph in final_host for ph in PARKING_HOSTS):
            print(f"      ⏭️  redirect ไป parking marketplace ({final_host}) — ข้าม")
            continue

        # Dead/empty lander: page fetched fine but renders no meaningful
        # content — no visible text, no form, and no off-host redirect found
        # by any layer. Nothing to phish with; skip instead of scoring an
        # empty shell (cloaked fingerprint landers that refuse to redirect
        # for automated visitors end up here).
        if (
            not redirect_off_host
            and len(strip_html(cand_text)) < 40
            and "<form" not in text_lc_early
        ):
            print(f"      ⏭️  หน้าว่างเปล่า (ไม่มีเนื้อหา/ฟอร์ม/redirect) — ข้าม")
            continue

        # Providers for reputation
        print(f"    🔍 ตรวจสอบจาก security providers...")
        providers = _provider_checks(
            cand_url, cand_domain, vt_key, otx_key, sb_key,
            phishtank_key, ipqs_key, threatfox_key,
        )

        # Heuristics
        heuristics_hits: List[str] = []
        text_lc = cand_text.lower()
        parsed_forms = _parse_forms(cand_text)
        has_form = parsed_forms["has_form"]
        has_password_field = parsed_forms["has_password_field"]
        kw_matches: Set[str] = set()
        for m in set(x.lower() for x in KEYWORD_RE.findall(text_lc)):
            kw_matches.add(m)
        if has_form:
            heuristics_hits.append("form detected")
        if has_password_field and not login_form_found:
            # scan_login_paths already covers "/" — this catches cases where
            # the fetched landing-page content differs from that probe
            # (query strings, session-dependent rendering).
            login_form_found = True
            heuristics_hits.append("password field on landing page")
        for k in sorted(kw_matches):
            heuristics_hits.append(f"keyword:{k}")

        # Keyword density: require >=3 distinct phishing keywords AND a form.
        # A single "login" in the nav does not trigger — phishing pages repeat
        # credential-harvesting language throughout the page.
        word_count = max(len(text_lc.split()), 1)
        kw_density = len(kw_matches) / word_count
        keyword_indicators = has_form and len(kw_matches) >= 3 and kw_density >= 0.002

        # Parked/for-sale domain pages reuse generic templates that often
        # contain a search form plus brand-unrelated keywords (e.g. "secure",
        # "payment" ad placeholders). That is not a phishing form — suppress
        # the keyword/form signal so parking pages don't score as suspicious.
        is_parked = _is_parked_domain(text_lc)
        if is_parked:
            heuristics_hits.append("parked domain (heuristics suppressed)")
            keyword_indicators = False

        # Hotlink official assets
        official_host = urlparse(official_url).hostname or ""
        hotlink = _hotlinks_official_assets(cand_text, official_host)
        if hotlink:
            heuristics_hits.append("hotlink brand assets")

        # Free hosting
        free_hosting = _is_free_hosting(cand_domain)
        if free_hosting:
            heuristics_hits.append("free hosting")

        # Login form found via path scan
        if login_form_found:
            heuristics_hits.append(
                f"login form found: {', '.join(login_scan.get('urls_hit', []) or login_scan.get('paths_hit', []))}"
            )

        # Favicon copied from official site
        if favicon_match:
            heuristics_hits.append("favicon matches official brand")

        # Redirect off to a different host (link cloaking)
        if redirect_off_host:
            heuristics_hits.append(f"redirects off-host to {final_host}")

        # WHOIS domain age
        age_days = _whois_age_days(cand_domain) if enable_whois else None

        # TLS meta (evidence only)
        tls = _tls_meta(cand_domain)

        # Advanced Analysis
        print(f"    🔬 กำลังวิเคราะห์ขั้นสูง...")
        advanced_analysis = comprehensive_analysis(cand_url, cand_domain, cand_text)
        
        # ML Enhancement
        print(f"    🤖 กำลังวิเคราะห์ด้วย Machine Learning...")
        ml_analysis = enhanced_phishing_detection(cand_url, cand_domain, cand_text)
        
        # Visual similarity check
        visual_similarity = calculate_visual_similarity(official_url, cand_url)
        
        # Extract advanced analysis results
        ssl_issues = len(advanced_analysis["ssl_analysis"]["issues"]) > 0
        redirect_chain = advanced_analysis["redirect_analysis"]["redirect_count"]
        javascript_obfuscation = advanced_analysis["javascript_analysis"]["obfuscated"]
        form_analysis = advanced_analysis["form_analysis"]["suspicious_forms"] > 0
        url_entropy = advanced_analysis["url_entropy"]
        dns_issues = advanced_analysis["dns_analysis"]["suspicious"]

        # Reputation aggregation — weighted score + hit count for multi-source bonus
        reputation_sources = [p.get("name") for p in providers if p.get("hit")]
        reputation_hit_count = len(reputation_sources)
        provider_score, _ = aggregate_provider_score(providers)

        # DNS blocklist (Quad9 + Spamhaus) — high-confidence, no API key needed
        print(f"    🛡️  ตรวจสอบ DNS blocklist...")
        dns_blocklist_hit = _dns_blocklist_check(cand_domain)
        if dns_blocklist_hit:
            heuristics_hits.append("dns blocklist (Quad9/Spamhaus)")
            print(f"      ⚠️  โดเมนถูก block โดย Quad9/Spamhaus")

        # Real network/registration signals from discovery (ip-api + WHOIS)
        proxy_hosting = bool(cand.get("proxy_hosting", False))
        geolocation_score = int(cand.get("geolocation_score", 0) or 0)
        historical_score = int(cand.get("historical_score", 0) or 0)

        # Compute advanced score
        score, label = compute_score_v3(
            reputation_hit_count=reputation_hit_count,
            keyword_indicators=keyword_indicators,
            domain_age_days=age_days,
            free_hosting=free_hosting,
            hotlink_assets=hotlink,
            login_form_found=login_form_found,
            favicon_match=favicon_match,
            redirect_off_host=redirect_off_host,
            visual_similarity=visual_similarity,
            ssl_issues=ssl_issues,
            redirect_chain=redirect_chain,
            javascript_obfuscation=javascript_obfuscation,
            form_analysis=form_analysis,
            url_entropy=url_entropy,
            dns_issues=dns_issues,
            proxy_hosting=proxy_hosting,
            geolocation_score=geolocation_score,
            historical_score=historical_score,
            provider_score=provider_score,
            dns_blocklist_hit=dns_blocklist_hit,
        )

        # Evidence
        title = extract_title(cand_text)
        evidence = {
            "title": title or None,
            "resolved_ip": ip,
            "liveness": liveness,
            "login_scan": login_scan,
            "favicon": {
                "match": favicon_match,
                "official_hash": official_favicon_hash,
                "candidate_hash": cand_favicon_hash,
            },
            "redirect": {
                "off_host": redirect_off_host,
                "final_host": final_host,
            },
            "tls": tls if tls else None,
            "advanced_analysis": {
                "url_entropy": url_entropy,
                "ssl_issues": ssl_issues,
                "redirect_count": redirect_chain,
                "javascript_obfuscated": javascript_obfuscation,
                "suspicious_forms": form_analysis,
                "dns_suspicious": dns_issues,
                "visual_similarity": visual_similarity,
                "overall_suspicious_score": advanced_analysis.get("suspicious_score", 0.0)
            },
            "ml_analysis": {
                "ml_score": ml_analysis.get("ml_score", 0.0),
                "ml_label": ml_analysis.get("ml_label", "Unknown"),
                "feature_count": ml_analysis.get("feature_count", 0),
                "high_risk_features": ml_analysis.get("high_risk_features", [])
            }
        }

        print(f"    📊 คะแนน: {score} ({label})")
        results.append(
            {
                "domain": cand_domain,
                "score": score,
                "label": label,
                "signals": {
                    "reputation": reputation_sources,
                    "heuristics": heuristics_hits,
                    "domain_age_days": age_days,
                },
                "evidence": evidence,
            }
        )

    # Build summary
    summary = {
        "total_candidates": len(results),
        "phishing": sum(1 for r in results if r.get("label") == "Phishing"),
        "suspicious": sum(1 for r in results if r.get("label") == "Suspicious"),
        "benign": sum(1 for r in results if r.get("label") == "Benign"),
    }
    
    # Debug: แสดงผลลัพธ์ทั้งหมด
    print(f"\n🔍 Debug - ผลลัพธ์ทั้งหมด:")
    for i, r in enumerate(results):
        print(f"   {i+1}. {r.get('domain', '')} - Score: {r.get('score', 0)} - Label: '{r.get('label', '')}'")

    finished_at = datetime.now(timezone.utc).isoformat()

    out: Dict[str, Any] = {
        "brand": official_domain,
        "normalized_url": official_url,
        "candidates": results,
        "meta": {
            "discovery": discovery_info,
            "summary": summary,
            "timestamps": {"started_at": started_at, "finished_at": finished_at},
        },
    }

    # Create data directory if it doesn't exist
    data_dir = "data"
    if not os.path.exists(data_dir):
        os.makedirs(data_dir)
        print(f"📁 สร้างโฟลเดอร์ {data_dir} แล้ว")
    
    # Save to data folder with timestamp
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"{data_dir}/results_{official_domain}_{timestamp}.json"
    
    print(f"\n💾 กำลังบันทึกผลลัพธ์ลงไฟล์ {filename}...")
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    
    print(f"✅ บันทึกผลลัพธ์เสร็จแล้ว!")
    print(f"📁 ไฟล์ที่บันทึก: {filename}")
    
    print(f"\n📈 สรุปผลการตรวจสอบ:")
    print(f"   - โดเมนทั้งหมด: {summary['total_candidates']}")
    print(f"   - ฟิชชิ่ง: {summary['phishing']}")
    print(f"   - น่าสงสัย: {summary['suspicious']}")
    print(f"   - ปลอดภัย: {summary['benign']}")
    
    # แสดงรายละเอียดโดเมนที่เจอ
    if results:
        print(f"\n🔍 รายละเอียดโดเมนที่ตรวจสอบ:")
        for result in results:
            domain = result.get("domain", "")
            score = result.get("score", 0)
            label = result.get("label", "")
            
            # สร้าง emoji ตาม label
            if label == "Phishing":
                emoji = "🚨"
            elif label == "Suspicious":
                emoji = "⚠️"
            else:
                emoji = "✅"
            
            # แสดงข้อมูลโดเมน
            print(f"   {emoji} {domain} (คะแนน: {score}, {label})")

            # โชว์ลิงค์หน้ากรอกอีเมล/รหัสผ่าน ถ้าเจอ login form จริง
            login_urls = (result.get("evidence", {}).get("login_scan", {}) or {}).get("urls_hit") or []
            if login_urls:
                print(f"      🔑 หน้ากรอกรหัสผ่าน: {', '.join(login_urls)}")


if __name__ == "__main__":
    main()
