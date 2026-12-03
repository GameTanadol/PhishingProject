import argparse
import contextlib
from concurrent.futures import ThreadPoolExecutor, as_completed
import csv
from datetime import datetime, timezone
from functools import lru_cache
import glob
import hashlib
import io
import ipaddress
import json
import os
import re
import socket
import ssl
import threading
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup
from dotenv import load_dotenv
import requests
import tldextract

# Load environment variables from .env file
load_dotenv()

from src.advanced_analysis import calculate_visual_similarity, comprehensive_analysis
from src.discovery import discover_domains
from src.ml_enhancement import enhanced_phishing_detection
from src.normalize import normalize_url
from src.providers.ipqualityscore import check_ipqs_url
from src.providers.openphish import check_openphish
from src.providers.otx import check_otx_domain
from src.providers.phishstats import check_phishstats_url
from src.providers.phishtank import check_phishtank_url
from src.providers.safebrowsing import check_safe_browsing_v4
from src.providers.scumware import check_scumware_url
from src.providers.threatfox import check_threatfox_domain
from src.providers.urlhaus import check_urlhaus_host
from src.providers.urlscan import search_urlscan_domain
from src.providers.vt import check_vt_url
from src.scoring import aggregate_provider_score, compute_score_v3_breakdown
from src.thai_brands import get_registry
from src.utils.favicon import get_favicon_hash, get_favicon_hashes
from src.utils.http import DEFAULT_HEADERS, DEFAULT_UA, fetch_json, fetch_text
from src.utils.login_scanner import scan_login_paths
from src.utils.text import KEYWORD_RE, extract_title, strip_html

# Network timeouts
FETCH_TIMEOUT = 10
OFFICIAL_FETCH_TIMEOUT = 25
REDIRECT_TIMEOUT = 5
BROWSER_TIMEOUT_MS = 8000
TLS_TIMEOUT = 5
RDAP_TIMEOUT = 6
DNS_TIMEOUT = 5

PRINT_LOCK = threading.Lock()
WHITELIST_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "whitelist.txt")


def _normalize_whitelist_entry(raw: str) -> str:
    s = (raw or "").strip().lower()
    if not s or s.startswith("#"):
        return ""
    s = s.split("#", 1)[0].strip()
    if not s:
        return ""
    if "://" in s:
        s = (urlparse(s).hostname or "").lower()
    else:
        s = s.split("/", 1)[0].split(":", 1)[0].strip()
    s = s.replace("[.]", ".").rstrip(".")
    if s.startswith("www."):
        s = s[4:]
    return s


def _load_whitelist(path: Optional[str] = None) -> Set[str]:
    candidates_paths = []
    if path:
        candidates_paths.append(path)
    candidates_paths.extend([
        WHITELIST_FILE,
        os.path.join(os.getcwd(), "whitelist.txt"),
    ])
    entries: Set[str] = set()
    for p in candidates_paths:
        if p and os.path.isfile(p):
            try:
                with open(p, "r", encoding="utf-8") as fh:
                    for line in fh:
                        norm = _normalize_whitelist_entry(line)
                        if norm:
                            entries.add(norm)
                break
            except Exception:
                continue
    return entries


def _is_whitelisted(domain: str, whitelist: Set[str]) -> bool:
    if not whitelist:
        return False
    d = _normalize_whitelist_entry(domain)
    if not d:
        return False
    if d in whitelist:
        return True
    reg = _registrable(d)
    if reg and reg in whitelist:
        return True
    for w in whitelist:
        if d.endswith("." + w):
            return True
    return False

FREE_HOSTING_SUFFIXES = (
    ".vercel.app",
    ".netlify.app",
    ".github.io",
    ".gitlab.io",
    ".web.app",
    ".firebaseapp.com",
    ".pages.dev",
    ".workers.dev",
    ".herokuapp.com",
    ".azurewebsites.net",
    ".000webhostapp.com",
    ".wixsite.com",
    ".weebly.com",
    ".wordpress.com",
    ".blogspot.com",
)

PARKING_HOSTS = (
    "godaddy.com",
    "sedo.com",
    "afternic.com",
    "dan.com",
    "hugedomains.com",
    "bodis.com",
    "parkingcrew.net",
)

SOFT_404_MARKERS = (
    "404 not found",
    "error 404",
    "404 error",
    "404 -",
    "page not found",
    "site not found",
    "file not found",
    "domain not found",
    "deployment not found",
    "this page could not be found",
    "the requested url was not found",
    "there isn't a github pages site here",
    "project not found",
    "ไม่พบหน้าที่ต้องการ",
    "ไม่พบหน้านี้",
    "ขออภัย ไม่พบหน้า",
)

PARKED_DOMAIN_MARKERS = (
    "domain is parked",
    "this domain is for sale",
    "buy this domain",
    "domain for sale",
    "- for sale",
    "is for sale",
    "parked free",
    "parked by",
    "courtesy of godaddy",
    "this web page is parked",
    "related searches",
)

_META_REFRESH_RE = re.compile(
    r'<meta[^>]+http-equiv=["\']?refresh["\']?[^>]*content=["\'][^;]*;\s*url=([^"\'>]+)',
    re.IGNORECASE,
)
_JS_LOCATION_RE = re.compile(
    r'(?:window\.)?location(?:\.href)?\s*(?:=|\.replace\(|\.assign\()\s*["\']([^"\']+)',
    re.IGNORECASE,
)
_THAI_CHAR_RE = re.compile(r"[\u0E00-\u0E7F]")
_EN_WORD_RE = re.compile(r"[a-zA-Z0-9]+")


def _import_whois_available() -> bool:
    try:
        import whois  # noqa: F401

        return True
    except Exception:
        return False


def _registrable(host: str) -> str:
    """Registrable domain (e.g. www.shopee.co.th -> shopee.co.th), lowercased."""
    try:
        ext = tldextract.extract(host or "")
        reg = getattr(ext, "top_domain_under_public_suffix", "") or getattr(
            ext, "registered_domain", ""
        )
        return (reg or host or "").lower()
    except Exception:
        return (host or "").lower()


def _brand_label(domain: str) -> str:
    try:
        ext = tldextract.extract(domain or "")
        return (ext.domain or "").lower()
    except Exception:
        return (domain or "").split(".")[0].lower()


def _brand_tokens(brand_label: str) -> List[str]:
    """Return brand stem + known Thai aliases (len >= 3) from thai_brands registry."""
    tokens = [brand_label] if brand_label else []
    try:
        profile = get_registry().profile_for(f"{brand_label}.com")
        for alias in profile.get("aliases", []):
            a = str(alias).lower().strip()
            if len(a) >= 3 and a not in tokens:
                tokens.append(a)
    except Exception:
        pass
    return tokens


def _has_brand_token(domain: str, brand_label: str) -> bool:
    d = (domain or "").lower()
    return any(tok in d for tok in _brand_tokens(brand_label))


def _short_fetch_error(error: Any) -> str:
    if not error:
        return "ไม่ทราบสาเหตุ"
    err = str(error).lower()
    if "certificate_verify_failed" in err:
        return "ใบรับรอง SSL ไม่ถูกต้อง"
    if "handshake" in err:
        return "SSL Handshake ล้มเหลว"
    if "connecttimeout" in err or "timed out" in err:
        return "เชื่อมต่อไม่สำเร็จ (Timeout)"
    if "connectionerror" in err:
        return "การเชื่อมต่อล้มเหลว"
    if "max retries exceeded" in err:
        return "เชื่อมต่อไม่สำเร็จ"
    if "sslerror" in err or "ssl_error" in err:
        return "การเชื่อมต่อ SSL ล้มเหลว"
    if "403" in err:
        return "เว็บไซต์ปฏิเสธการเชื่อมต่อ (403)"
    if "429" in err:
        return "เว็บไซต์จำกัดการเข้าถึง (429)"
    if "cloudflare" in err:
        return "เว็บไซต์มีระบบป้องกัน Cloudflare"
    return "ไม่สามารถเชื่อมต่อเว็บไซต์ได้"


def _valid_candidate_domain(domain: str) -> bool:
    if not domain:
        return False
    d = domain.strip().lower().rstrip(".")
    if len(d) > 253 or "://" in d or "/" in d or " " in d:
        return False
    try:
        ipaddress.ip_address(d)
        return False
    except ValueError:
        pass
    if "." not in d or d.startswith(".") or d.endswith("."):
        return False
    labels = d.split(".")
    if any(
        not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
        for label in labels
    ):
        return False
    try:
        d.encode("idna")
    except Exception:
        return False
    return True


def _is_free_hosting(domain: str) -> bool:
    d = (domain or "").lower()
    return any(d.endswith(suf) for suf in FREE_HOSTING_SUFFIXES)


def _candidate_relevance(domain: str, brand_label: str, source: str) -> int:
    d = (domain or "").lower()
    score = 0
    if _has_brand_token(d, brand_label):
        score += 40
    if source in {
        "typo_squatting",
        "thai_brand",
        "certificate_transparency",
        "advanced_patterns",
        "ml_enhanced",
        "ai_powered",
        "free_hosting",
        "threat_feed",
    }:
        score += 30
    if source == "urlscan":
        score += 15
    if any(
        k in d
        for k in (
            "login", "signin", "secure", "verify", "account",
            "support", "update", "reset", "wallet", "payment",
            "auth", "otp", "kyc", "official", "thai", "-th",
        )
    ):
        score += 20
    if _is_free_hosting(d):
        score += 5
    return min(100, score)


@lru_cache(maxsize=4096)
def _resolve_ip(domain: str) -> Optional[str]:
    try:
        info = socket.getaddrinfo(domain, 443, proto=socket.IPPROTO_TCP)
        return info[0][4][0] if info else None
    except Exception:
        return None


@lru_cache(maxsize=2048)
def _ip_enrichment(ip: str) -> Dict[str, str]:
    """ดึงข้อมูล ASN, ISP/Hosting และประเทศของ IP (สำหรับแนบเป็นหลักฐาน IOC)"""
    if not ip:
        return {}
    try:
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved:
            return {}
    except ValueError:
        return {}
    try:
        resp, status, err = fetch_json(
            f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,isp,org,as",
            timeout=4,
            retries=0,
        )
        if err or status != 200 or not isinstance(resp, dict) or resp.get("status") != "success":
            return {}
        return {
            "asn": str(resp.get("as") or "").strip(),
            "isp": str(resp.get("isp") or resp.get("org") or "").strip(),
            "country": str(resp.get("countryCode") or resp.get("country") or "").strip(),
        }
    except Exception:
        return {}


def _redirect_final_host(url: str, timeout: float = REDIRECT_TIMEOUT) -> Optional[str]:
    try:
        with requests.Session() as sess:
            sess.headers.update(DEFAULT_HEADERS)
            resp = sess.get(url, timeout=timeout, allow_redirects=True)
            return (urlparse(resp.url).hostname or "").lower() or None
    except Exception:
        return None


def _static_redirect_target(html: str, base_url: str) -> Optional[str]:
    if not html:
        return None
    m = _META_REFRESH_RE.search(html) or _JS_LOCATION_RE.search(html)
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


def _http_status_class(status_code: Optional[int]) -> str:
    """จัดกลุ่ม HTTP Status Code เป็น 1xx / 2xx / 3xx / 4xx / 5xx / ERR"""
    if status_code is None:
        return "ERR"
    try:
        code_int = int(status_code)
    except Exception:
        return "ERR"
    if 100 <= code_int < 200:
        return "1xx"
    if 200 <= code_int < 300:
        return "2xx"
    if 300 <= code_int < 400:
        return "3xx"
    if 400 <= code_int < 500:
        return "4xx"
    if 500 <= code_int < 600:
        return "5xx"
    return "ERR"


def _is_soft_404(html: str, visible_text: str) -> bool:
    """ตรวจจับหน้า Soft-404 (เว็บตอบ 200 OK แต่เนื้อหาแจ้งว่า 404 / ไม่พบหน้าเว็บ)"""
    if not html:
        return False
    title_lc = (extract_title(html) or "").lower()
    if any(m in title_lc for m in SOFT_404_MARKERS):
        return True
    vis_lc = (visible_text or "").lower().strip()
    if len(vis_lc) < 800 and any(m in vis_lc for m in SOFT_404_MARKERS):
        return True
    return False


def _is_parked_domain(text_lc: str) -> bool:
    if not text_lc:
        return False
    return any(marker in text_lc for marker in PARKED_DOMAIN_MARKERS)


def _looks_suspicious_for_browser_check(html: str) -> bool:
    if not html:
        return True
    text_lc = html.lower()
    if _is_parked_domain(text_lc):
        return True
    script_count = text_lc.count("<script")
    body_text_len = len(strip_html(html))
    if script_count >= 3 and body_text_len < 500:
        return True
    if script_count >= 1 and body_text_len < 100:
        return True
    return False


def _browser_redirect_final_host(
    url: str, timeout_ms: int = BROWSER_TIMEOUT_MS
) -> Optional[str]:
    try:
        from playwright.sync_api import sync_playwright
    except Exception:
        return None
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            try:
                context = browser.new_context(user_agent=DEFAULT_UA, locale="th-TH")
                page = context.new_page()
                page.goto(url, timeout=timeout_ms, wait_until="load")
                page.wait_for_timeout(3000)
                final_url = page.url
            finally:
                browser.close()
        return (urlparse(final_url).hostname or "").lower() or None
    except Exception:
        return None


@lru_cache(maxsize=2048)
def _tls_meta(domain: str, timeout: float = TLS_TIMEOUT) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert() or {}
                der_cert = ssock.getpeercert(binary_form=True)
        if der_cert:
            out["sha256_fingerprint"] = hashlib.sha256(der_cert).hexdigest().upper()
        issuer = cert.get("issuer")
        not_before = cert.get("notBefore")
        out["issuer"] = issuer
        out["not_before"] = not_before
        if not_before:
            try:
                nb = datetime.strptime(not_before, "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=timezone.utc
                )
                out["age_days"] = max(0, (datetime.now(timezone.utc) - nb).days)
            except Exception:
                pass
    except Exception as e:
        out["error"] = str(e)
    return out


def _hotlinks_official_assets(html: str, official_host: str) -> bool:
    if not html or not official_host:
        return False
    h = html.lower()
    host = official_host.lower()
    return (f"//{host}/" in h) or (f"://{host}/" in h)


def _parse_forms(html: str) -> Dict[str, bool]:
    result = {"has_form": False, "has_password_field": False}
    if not html:
        return result
    try:
        soup = BeautifulSoup(html, "lxml")
    except Exception:
        return result
    result["has_form"] = bool(soup.find("form"))
    if soup.find("input", {"type": re.compile(r"^password$", re.I)}):
        result["has_password_field"] = True
    return result


@lru_cache(maxsize=2048)
def _rdap_age_days(registrable: str) -> Optional[int]:
    """Get domain age via RDAP (HTTPS) — supports .co.th / .th."""
    endpoints = [f"https://rdap.org/domain/{registrable}"]
    if registrable.endswith(".th"):
        endpoints.insert(0, f"https://rdap.thains.co.th/domain/{registrable}")

    for ep in endpoints:
        try:
            resp, status, err = fetch_json(
                ep,
                headers={"Accept": "application/rdap+json, application/json"},
                timeout=RDAP_TIMEOUT,
                retries=0,
            )
            if err or status != 200 or not isinstance(resp, dict):
                continue
            for ev in resp.get("events") or []:
                if not isinstance(ev, dict):
                    continue
                if str(ev.get("eventAction") or "").lower() == "registration":
                    date_str = str(ev.get("eventDate") or "").strip()
                    if not date_str:
                        continue
                    created = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
                    if created.tzinfo is None:
                        created = created.replace(tzinfo=timezone.utc)
                    return max(0, (datetime.now(timezone.utc) - created).days)
        except Exception:
            continue
    return None


@lru_cache(maxsize=2048)
def _whois_age_days(domain: str) -> Optional[int]:
    registrable = _registrable(domain)
    if not registrable:
        return None

    # .th มักปฏิเสธ raw WHOIS — ข้ามไป RDAP ตรงเลยเพื่อไม่ให้ค้าง
    if not registrable.endswith(".th"):
        try:
            import whois  # type: ignore

            ex = ThreadPoolExecutor(max_workers=1)
            try:
                w = ex.submit(whois.whois, registrable).result(timeout=6)
            finally:
                ex.shutdown(wait=False)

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


def _dns_blocklist_check(domain: str) -> bool:
    """Query Quad9 + Spamhaus DBL via DNS — no API key required."""
    import dns.resolver

    try:
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = ["9.9.9.9"]
        resolver.timeout = DNS_TIMEOUT
        resolver.lifetime = DNS_TIMEOUT
        resolver.resolve(domain, "A")
        quad9_blocked = False
    except dns.resolver.NXDOMAIN:
        quad9_blocked = True
    except Exception:
        quad9_blocked = False

    if quad9_blocked:
        return True

    try:
        resolver2 = dns.resolver.Resolver(configure=False)
        resolver2.nameservers = ["8.8.8.8"]
        resolver2.timeout = DNS_TIMEOUT
        resolver2.lifetime = DNS_TIMEOUT
        answers = resolver2.resolve(f"{domain}.dbl.spamhaus.org", "A")
        for rdata in answers:
            if str(rdata).startswith("127.0.1."):
                return True
    except Exception:
        pass

    return False


def _estimate_word_count(visible_text: str) -> int:
    en_words = len(_EN_WORD_RE.findall(visible_text))
    thai_chars = len(_THAI_CHAR_RE.findall(visible_text))
    return max(1, en_words + (thai_chars // 5))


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
    provider_specs = [
        ("VirusTotal", lambda: check_vt_url(url, vt_key), bool(vt_key)),
        ("Google Safe Browsing", lambda: check_safe_browsing_v4(url, sb_key), bool(sb_key)),
        ("OTX", lambda: check_otx_domain(domain, otx_key), bool(otx_key)),
        ("URLhaus", lambda: check_urlhaus_host(domain), True),
        ("OpenPhish", lambda: check_openphish(url, domain), True),
        ("PhishStats", lambda: check_phishstats_url(url), True),
        ("SCUMWARE", lambda: check_scumware_url(url), True),
        ("PhishTank", lambda: check_phishtank_url(url, phishtank_key), True),
        ("IPQualityScore", lambda: check_ipqs_url(url, ipqs_key), bool(ipqs_key)),
        ("ThreatFox", lambda: check_threatfox_domain(domain, threatfox_key), bool(threatfox_key)),
    ]

    active_providers = [(name, func) for name, func, enabled in provider_specs if enabled]
    results: List[Dict[str, Any]] = []
    provider_workers = min(6, max(1, len(active_providers)))

    with ThreadPoolExecutor(max_workers=provider_workers) as executor:
        futures = {executor.submit(func): name for name, func in active_providers}
        for future in as_completed(futures):
            name = futures[future]
            try:
                res = future.result()
                if isinstance(res, dict):
                    results.append(res)
                else:
                    results.append(
                        {
                            "name": name,
                            "category": "provider",
                            "hit": False,
                            "weight": 0,
                            "details": {"error": "invalid provider response"},
                        }
                    )
            except Exception as e:
                results.append(
                    {
                        "name": name,
                        "category": "provider",
                        "hit": False,
                        "weight": 0,
                        "details": {"error": str(e)},
                    }
                )

    return results


def _process_candidate(
    cand: Dict[str, Any],
    official_url: str,
    official_domain: str,
    official_registrable: str,
    official_host: str,
    official_favicon_hashes: Set[int],
    official_text: str,
    brand_label: str,
    vt_key: str,
    otx_key: str,
    sb_key: str,
    phishtank_key: str,
    ipqs_key: str,
    threatfox_key: str,
    urlscan_key: str,
    enable_whois: bool,
) -> Optional[Dict[str, Any]]:
    """Process one candidate through the full v1.5+ pipeline."""
    cand_domain = cand.get("domain")
    if not cand_domain:
        return None

    cand_url = f"https://{cand_domain}/"
    ip = _resolve_ip(cand_domain)
    dns_resolves = bool(ip)

    cand_text, status_code, fetch_err, fetch_final_url = fetch_text(
        cand_url,
        timeout=FETCH_TIMEOUT,
        max_redirects=3,
        max_bytes=2 * 1024 * 1024,
        retries=1,
    )
    cand_text = cand_text or ""

    http_class = _http_status_class(status_code)
    http_reachable = (
        dns_resolves
        and status_code is not None
        and 200 <= status_code < 400
    )
    has_http_response = (
        dns_resolves
        and status_code is not None
        and 100 <= status_code < 600
    )

    liveness = {
        "dns_resolves": dns_resolves,
        "http_status": status_code,
        "http_class": http_class,
        "http_reachable": http_reachable,
        "fetch_error": fetch_err,
        "web_access_failed": not http_reachable,
    }

    console_steps: List[str] = []

    err_lc = (fetch_err or "").lower()
    is_ssl_error = any(k in err_lc for k in ("ssl", "certificate", "handshake"))
    # รองรับการตรวจจับทุกช่วง HTTP Status (1xx, 2xx, 3xx, 4xx, 5xx) และ SSL error
    # ตัดออกเฉพาะโดเมนที่ DNS ไม่ตอบหรือเชื่อมต่อไม่ติดจริง ๆ (Timeout / Connection refused)
    should_analyze = has_http_response or (dns_resolves and is_ssl_error)

    # 1. Liveness filter: ตัดออกเฉพาะโดเมนที่ไม่มีการตอบกลับใด ๆ จากเซิร์ฟเวอร์
    if not should_analyze:
        return {
            "domain": cand_domain,
            "resolved_ip": ip,
            "_skipped": True,
            "_skip_reason": (
                f"เข้าเว็บไม่ได้ ({_short_fetch_error(fetch_err) if fetch_err else f'HTTP {status_code}'})"
            ),
            "_console_steps": [
                f"🌐 DNS: {ip if ip else 'ไม่พบ IP'} | HTTP: {status_code or 'ไม่มี response'}"
            ],
        }

    text_lc_early = cand_text.lower()
    visible_text = strip_html(cand_text)

    if not http_reachable:
        reason_txt = _short_fetch_error(fetch_err) if fetch_err else f"HTTP {status_code}"
        console_steps.append(
            f"⚠️ เข้าเนื้อหาหน้าเว็บไม่ได้ ({reason_txt}) — ตรวจต่อผ่าน Providers / DNS / WHOIS / SSL"
        )

    # 2. Redirect-off-host & Parking filter (ตรวจเมื่อดึงหน้าเว็บได้)
    final_host: Optional[str] = None
    if http_reachable:
        try:
            cand_host_lc = (urlparse(cand_url).hostname or "").lower()
            if fetch_final_url and fetch_final_url != cand_url:
                final_host = (urlparse(fetch_final_url).hostname or "").lower() or None
            elif fetch_err is None:
                deeper_host = _redirect_final_host(cand_url)
                if deeper_host and deeper_host != cand_host_lc:
                    final_host = deeper_host

            static_target = _static_redirect_target(cand_text, fetch_final_url or cand_url)
            current_host_lc = final_host or cand_host_lc
            if static_target and static_target != current_host_lc:
                final_host = static_target
            elif (
                _looks_suspicious_for_browser_check(cand_text)
                and not final_host
                and status_code in (200, 301, 302)
            ):
                browser_host = _browser_redirect_final_host(cand_url)
                if browser_host and browser_host != cand_host_lc:
                    final_host = browser_host
        except Exception:
            final_host = None

    final_registrable = _registrable(final_host) if final_host else ""
    cand_registrable = _registrable(cand_domain)

    redirect_off_host = bool(
        final_registrable
        and final_registrable != cand_registrable
        and final_registrable != official_registrable
    )
    redirected_to_parking = any(h in (final_host or "") for h in PARKING_HOSTS) or any(
        h in text_lc_early for h in PARKING_HOSTS
    )
    is_parked = _is_parked_domain(text_lc_early) or redirected_to_parking

    if redirect_off_host:
        return {
            "domain": cand_domain,
            "resolved_ip": ip,
            "_skipped": True,
            "_skip_reason": f"Redirect ออกไปโดเมนอื่น ({final_host})",
            "_console_steps": console_steps,
        }

    if is_parked:
        return {
            "domain": cand_domain,
            "resolved_ip": ip,
            "_skipped": True,
            "_skip_reason": "Parked / For-Sale Domain",
            "_console_steps": console_steps,
        }

    # 3. Login scan + Favicon (รันเฉพาะเมื่อเข้าหน้าเว็บได้จริง)
    login_scan: Dict[str, Any] = {}
    cand_favicon_hash: Optional[int] = None
    if http_reachable:
        with ThreadPoolExecutor(max_workers=2) as ex_lf:
            f_login = ex_lf.submit(scan_login_paths, cand_url)
            f_favicon = ex_lf.submit(get_favicon_hash, cand_url, cand_text)
            try:
                login_scan = f_login.result() or {}
            except Exception:
                login_scan = {}
            try:
                cand_favicon_hash = f_favicon.result()
            except Exception:
                cand_favicon_hash = None

    login_form_found = bool(login_scan.get("found", False))
    favicon_match = (
        cand_favicon_hash is not None
        and cand_favicon_hash in official_favicon_hashes
    )

    # Empty/dead lander filter (ใช้เฉพาะเมื่อได้ 200 OK แต่หน้าว่างเปล่า)
    parsed_forms = _parse_forms(cand_text)
    has_form = parsed_forms["has_form"]
    has_password_field = parsed_forms["has_password_field"]
    if (
        http_reachable
        and len(visible_text) < 40
        and not has_form
        and not login_form_found
        and not favicon_match
    ):
        return {
            "domain": cand_domain,
            "resolved_ip": ip,
            "_skipped": True,
            "_skip_reason": "หน้าเว็บว่างเปล่า ไม่มีเนื้อหา/ฟอร์ม",
            "_console_steps": console_steps,
        }

    # บันทึกสถานะ Soft-404 ไว้ใน liveness เพื่อให้ตรวจสอบหรือกรองออกด้วย check_live.py ได้
    is_soft_404 = bool(
        http_reachable
        and _is_soft_404(cand_text, visible_text)
        and not has_password_field
        and not login_form_found
    )
    liveness["is_soft_404"] = is_soft_404

    # 4. Security providers (parallel)
    providers = _provider_checks(
        cand_url,
        cand_domain,
        vt_key,
        otx_key,
        sb_key,
        phishtank_key,
        ipqs_key,
        threatfox_key,
    )

    # 5. Heuristics (Thai + EN keyword density บน visible_text)
    heuristics_hits: List[str] = []
    kw_raw = KEYWORD_RE.findall(visible_text)
    kw_list: List[str] = []
    for item in kw_raw:
        tok = next((s for s in item if s), "") if isinstance(item, tuple) else str(item)
        if tok:
            kw_list.append(tok.lower())
    kw_matches: Set[str] = set(kw_list)

    if has_form:
        heuristics_hits.append("form detected")
    if has_password_field and not login_form_found:
        login_form_found = True
        heuristics_hits.append("password field on landing page")
    for k in sorted(kw_matches):
        heuristics_hits.append(f"keyword:{k}")

    word_count = _estimate_word_count(visible_text)
    kw_density = len(kw_list) / word_count
    keyword_indicators = (
        (has_form or login_form_found)
        and len(kw_matches) >= 3
        and kw_density >= 0.002
    )

    hotlink = _hotlinks_official_assets(cand_text, official_host)
    if hotlink:
        heuristics_hits.append("hotlink brand assets")

    free_hosting = _is_free_hosting(cand_domain)
    if free_hosting:
        heuristics_hits.append("free hosting")

    if login_form_found:
        hit_paths = login_scan.get("urls_hit") or login_scan.get("paths_hit") or ["/"]
        heuristics_hits.append(f"login form found: {', '.join(map(str, hit_paths))}")
    if favicon_match:
        heuristics_hits.append("favicon matches official brand")

    # 6. Deep analyses concurrently
    age_days: Optional[int] = None
    tls_info: Dict[str, Any] = {}
    advanced_analysis: Dict[str, Any] = {}
    ml_analysis: Dict[str, Any] = {}
    visual_similarity = 0.0
    dns_blocklist_hit = False

    with ThreadPoolExecutor(max_workers=6) as ex:
        f_tls = ex.submit(_tls_meta, cand_domain)
        f_whois = ex.submit(_whois_age_days, cand_domain) if enable_whois else None
        f_advanced = ex.submit(comprehensive_analysis, cand_url, cand_domain, cand_text)
        f_ml = ex.submit(enhanced_phishing_detection, cand_url, cand_domain, cand_text)
        f_visual = (
            ex.submit(
                calculate_visual_similarity,
                official_url,
                cand_url,
                official_text,
                cand_text,
            )
            if cand_text
            else None
        )
        f_blocklist = ex.submit(_dns_blocklist_check, cand_domain)

        if f_whois is not None:
            try:
                age_days = f_whois.result(timeout=8)
            except Exception:
                age_days = None
        try:
            tls_info = f_tls.result() or {}
        except Exception:
            tls_info = {}
        try:
            advanced_analysis = f_advanced.result() or {}
        except Exception:
            advanced_analysis = {}
        try:
            ml_analysis = f_ml.result() or {}
        except Exception:
            ml_analysis = {}
        if f_visual is not None:
            try:
                visual_similarity = float(f_visual.result() or 0.0)
            except Exception:
                visual_similarity = 0.0
        try:
            dns_blocklist_hit = bool(f_blocklist.result())
        except Exception:
            dns_blocklist_hit = False

    if dns_blocklist_hit:
        heuristics_hits.append("dns blocklist (Quad9/Spamhaus)")

    ssl_issues = len(advanced_analysis.get("ssl_analysis", {}).get("issues", [])) > 0
    redirect_chain = int(
        advanced_analysis.get("redirect_analysis", {}).get("redirect_count", 0) or 0
    )
    javascript_obfuscation = bool(
        advanced_analysis.get("javascript_analysis", {}).get("obfuscated", False)
    )
    form_analysis = (
        int(advanced_analysis.get("form_analysis", {}).get("suspicious_forms", 0) or 0) > 0
    )
    url_entropy = float(advanced_analysis.get("url_entropy", 0.0) or 0.0)
    dns_issues = bool(
        advanced_analysis.get("dns_analysis", {}).get("suspicious", False)
    )

    ml_score = float(ml_analysis.get("ml_score", 0.0) or 0.0)
    ml_label = str(ml_analysis.get("ml_label", "Unknown"))
    feature_count = int(ml_analysis.get("feature_count", 0) or 0)
    high_risk_features = ml_analysis.get("high_risk_features", []) or []

    # 7. Final scoring (compute_score_v3_breakdown)
    reputation_sources = [p.get("name") for p in providers if p.get("hit")]
    provider_score, reputation_hit_count = aggregate_provider_score(providers)

    proxy_hosting = bool(cand.get("proxy_hosting", False))
    geolocation_score = int(cand.get("geolocation_score", 0) or 0)
    historical_score = int(cand.get("historical_score", 0) or 0)

    score, label, score_breakdown = compute_score_v3_breakdown(
        reputation_hit_count=reputation_hit_count,
        keyword_indicators=keyword_indicators,
        domain_age_days=age_days,
        free_hosting=free_hosting,
        hotlink_assets=hotlink,
        login_form_found=login_form_found,
        favicon_match=favicon_match,
        redirect_off_host=False,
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
        ml_score=ml_score,
    )

    # 8. Build clean console summary
    emoji = "🚨" if label == "Phishing" else ("⚠️" if label == "Suspicious" else "✅")
    http_display = status_code if status_code is not None else _short_fetch_error(fetch_err)
    console_steps.extend(
        [
            f"🌐 DNS: {ip} | HTTP: {http_display} | Domain Age: {f'{age_days} วัน' if age_days is not None else 'ไม่พบข้อมูล'}",
            f"🔐 Login/Credential Form: {'พบ ⚠️' if login_form_found else 'ไม่พบ'} | 🖼️ Favicon: {'ตรงกับเว็บหลัก ⚠️' if favicon_match else 'ไม่ตรง'}",
            f"🔬 Visual Similarity: {visual_similarity:.2f} | ML: {ml_score:.2f} ({ml_label}) | Blocklist: {'พบ ⚠️' if dns_blocklist_hit else 'ไม่พบ'}",
            f"🛡️ Reputation Hits ({reputation_hit_count}): {', '.join(reputation_sources) if reputation_sources else 'ไม่มี'}",
            f"{emoji} คะแนนสุดท้าย: {score}/100 ({label})",
        ]
    )

    title = extract_title(cand_text)
    evidence = {
        "title": title or None,
        "resolved_ip": ip,
        "liveness": liveness,
        "login_scan": login_scan,
        "favicon": {
            "match": favicon_match,
            "official_hashes": sorted(official_favicon_hashes),
            "candidate_hash": cand_favicon_hash,
        },
        "redirect": {
            "off_host": redirect_off_host,
            "final_host": final_host,
        },
        "tls": tls_info if tls_info else None,
        "providers": providers,
        "score_breakdown": score_breakdown,
        "advanced_analysis": {
            "url_entropy": url_entropy,
            "ssl_issues": ssl_issues,
            "redirect_count": redirect_chain,
            "javascript_obfuscated": javascript_obfuscation,
            "suspicious_forms": form_analysis,
            "dns_suspicious": dns_issues,
            "visual_similarity": visual_similarity,
            "overall_suspicious_score": advanced_analysis.get("suspicious_score", 0.0),
        },
        "ml_analysis": {
            "ml_score": ml_score,
            "ml_label": ml_label,
            "feature_count": feature_count,
            "high_risk_features": high_risk_features,
        },
    }

    return {
        "domain": cand_domain,
        "source": cand.get("source", "unknown"),
        "score": score,
        "label": label,
        "_console_steps": console_steps,
        "signals": {
            "reputation": reputation_sources,
            "heuristics": heuristics_hits,
            "domain_age_days": age_days,
        },
        "evidence": evidence,
    }


def _defang_ioc(value: str) -> str:
    """แปลง URL/Domain/IP ให้ปลอดภัยเวลาเอาไปแปะในรายงานหรือแชท (กันเผลอกดคลิก)"""
    s = (value or "").strip()
    if not s:
        return ""
    s = re.sub(r"^https://", "hxxps://", s, flags=re.IGNORECASE)
    s = re.sub(r"^http://", "hxxp://", s, flags=re.IGNORECASE)
    return s.replace(".", "[.]")


def _extract_iocs(
    evaluated_results: List[Dict[str, Any]],
    include_labels: tuple = ("phishing", "suspicious"),
) -> Dict[str, Any]:
    """สกัด IOC (Domain, URL, IP, SSL SHA-256, Favicon Hash) พร้อม ASN/ISP/Country"""
    domains: Set[str] = set()
    urls: Set[str] = set()
    ips: Set[str] = set()
    ssl_hashes: Set[str] = set()
    favicon_hashes: Set[str] = set()
    records: List[Dict[str, Any]] = []
    seen_records: Set[tuple] = set()

    phishing_count = 0
    suspicious_count = 0
    now_iso = datetime.now(timezone.utc).isoformat()

    for item in evaluated_results or []:
        if not isinstance(item, dict):
            continue

        label = str(item.get("label") or "").strip()
        label_low = label.lower()
        if label_low not in include_labels:
            continue

        if label_low == "phishing":
            phishing_count += 1
        elif label_low == "suspicious":
            suspicious_count += 1

        score = item.get("score", 0)
        domain = str(item.get("domain") or "").strip().lower()
        discovery_source = str(item.get("source") or "unknown").strip()
        signals = item.get("signals") or {}
        evidence = item.get("evidence") or {}

        # รวมรายชื่อ provider ที่ตรวจเจอ (hit=True)
        hit_sources: List[str] = [
            str(s) for s in (signals.get("reputation") or []) if s
        ]
        if not hit_sources:
            for p in evidence.get("providers") or []:
                if isinstance(p, dict) and p.get("hit") and p.get("name"):
                    hit_sources.append(str(p["name"]))
        sources_str = ", ".join(hit_sources) if hit_sources else f"heuristics ({discovery_source})"

        # สร้างรายการ URL ที่เกี่ยวข้อง (หน้าหลัก + หน้าล็อกอินที่สแกนเจอถ้ามี)
        item_urls: List[str] = []
        if domain:
            item_urls.append(f"https://{domain}/")
        login_scan = evidence.get("login_scan") or {}
        for hit_u in login_scan.get("urls_hit") or []:
            u_str = str(hit_u).strip()
            if u_str and u_str not in item_urls:
                item_urls.append(u_str)

        # ดึง IP และ enrich ข้อมูล ASN / ISP / Country
        item_ips: Set[str] = set()
        resolved_ip = evidence.get("resolved_ip")
        ip_meta: Dict[str, str] = {}
        if isinstance(resolved_ip, str) and resolved_ip.strip():
            ip_clean = resolved_ip.strip()
            item_ips.add(ip_clean)
            ip_meta = _ip_enrichment(ip_clean)

        # ดึง SSL SHA-256 Fingerprint
        tls_info = evidence.get("tls") or {}
        tls_sha256 = str(tls_info.get("sha256_fingerprint") or "").strip()

        # ดึง Favicon Hash (กรณีจับได้)
        fav_info = evidence.get("favicon") or {}
        cand_fav = fav_info.get("candidate_hash")
        fav_hash_str = str(cand_fav).strip() if cand_fav is not None else ""

        liveness_info = evidence.get("liveness") or {}
        http_status_val = liveness_info.get("http_status")
        http_status_str = str(http_status_val) if http_status_val is not None else ""

        asn_val = ip_meta.get("asn", "")
        isp_val = ip_meta.get("isp", "")
        country_val = ip_meta.get("country", "")

        def _add_record(ioc_type: str, raw_val: str) -> None:
            if not raw_val:
                return
            key = (ioc_type, raw_val)
            if key in seen_records:
                return
            seen_records.add(key)
            records.append(
                {
                    "type": ioc_type,
                    "indicator": raw_val,
                    "defanged": (
                        _defang_ioc(raw_val)
                        if ioc_type in ("domain", "url", "ip")
                        else raw_val
                    ),
                    "verdict": label,
                    "score": score,
                    "http_status": http_status_str,
                    "discovery_source": discovery_source,
                    "sources": sources_str,
                    "asn": asn_val,
                    "isp": isp_val,
                    "country": country_val,
                    "tls_sha256": tls_sha256,
                    "observed_at": now_iso,
                }
            )

        if domain:
            domains.add(domain)
            _add_record("domain", domain)
        for u in item_urls:
            urls.add(u)
            _add_record("url", u)
        for ip_val in sorted(item_ips):
            ips.add(ip_val)
            _add_record("ip", ip_val)
        if tls_sha256:
            ssl_hashes.add(tls_sha256)
            _add_record("ssl_sha256", tls_sha256)
        if fav_hash_str:
            favicon_hashes.add(fav_hash_str)
            _add_record("favicon_hash", fav_hash_str)

    return {
        "summary": {
            "phishing_targets": phishing_count,
            "suspicious_targets": suspicious_count,
            "unique_domains": len(domains),
            "unique_urls": len(urls),
            "unique_ips": len(ips),
            "unique_ssl_sha256": len(ssl_hashes),
            "unique_favicon_hashes": len(favicon_hashes),
            "total_iocs": len(records),
        },
        "domains": sorted(domains),
        "defanged_domains": [_defang_ioc(d) for d in sorted(domains)],
        "urls": sorted(urls),
        "defanged_urls": [_defang_ioc(u) for u in sorted(urls)],
        "ips": sorted(ips),
        "ssl_sha256": sorted(ssl_hashes),
        "favicon_hashes": sorted(favicon_hashes),
        "records": records,
    }


def _export_ioc_files(
    iocs: Dict[str, Any],
    target_domain: str,
    output_dir: str = "data",
    timestamp: Optional[str] = None,
) -> Dict[str, str]:
    """บันทึกไฟล์ IOC เป็น CSV (สำหรับวิเคราะห์/SIEM) และ TXT Blocklist (สำหรับ Firewall)"""
    os.makedirs(output_dir, exist_ok=True)
    ts = timestamp or datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_target = re.sub(r"[^a-zA-Z0-9._-]", "_", (target_domain or "scan").strip())

    csv_path = os.path.join(output_dir, f"ioc_{safe_target}_{ts}.csv")
    txt_path = os.path.join(output_dir, f"ioc_{safe_target}_{ts}_blocklist.txt")

    records = iocs.get("records", [])
    with open(csv_path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "type",
                "indicator",
                "defanged",
                "verdict",
                "score",
                "http_status",
                "discovery_source",
                "sources",
                "asn",
                "isp",
                "country",
                "tls_sha256",
                "observed_at",
            ],
        )
        writer.writeheader()
        for row in records:
            writer.writerow(row)

    with open(txt_path, "w", encoding="utf-8") as f:
        f.write(f"# IOC Blocklist for target: {target_domain}\n")
        f.write(f"# Generated at: {datetime.now(timezone.utc).isoformat()}\n\n")
        f.write("# --- DOMAINS ---\n")
        for d in iocs.get("domains", []):
            f.write(f"{d}\n")
        f.write("\n# --- IPS ---\n")
        for ip in iocs.get("ips", []):
            f.write(f"{ip}\n")
        f.write("\n# --- URLS ---\n")
        for u in iocs.get("urls", []):
            f.write(f"{u}\n")
        f.write("\n# --- SSL SHA-256 ---\n")
        for h in iocs.get("ssl_sha256", []):
            f.write(f"{h}\n")

    return {"csv": csv_path, "txt": txt_path}


def _send_telegram_alert(
    target_domain: str,
    summary: Dict[str, Any],
    iocs: Dict[str, Any],
    bot_token: str = "",
    chat_id: str = "",
    max_items: int = 10,
) -> Dict[str, Any]:
    """ส่งแจ้งเตือน IOC (แบบ Defang) เข้า Telegram อัตโนมัติเมื่อตั้งค่าใน .env"""
    token = (bot_token or os.getenv("TELEGRAM_BOT_TOKEN", "")).strip()
    cid = (chat_id or os.getenv("TELEGRAM_CHAT_ID", "")).strip()
    if not token or not cid:
        return {"sent": False, "reason": "telegram_not_configured"}

    domain_records = [
        r for r in (iocs.get("records") or []) if r.get("type") == "domain"
    ]
    if not domain_records:
        return {"sent": False, "reason": "no_risky_iocs"}

    lines = [
        f"🚨 Phishing/IOC Alert: {target_domain}",
        (
            f"Phishing: {summary.get('phishing', 0)} | "
            f"Suspicious: {summary.get('suspicious', 0)} | "
            f"IOCs: {iocs.get('summary', {}).get('total_iocs', 0)}"
        ),
        "",
        "Top Flagged Domains (Defanged):",
    ]
    for rec in domain_records[:max_items]:
        icon = "🚨" if str(rec.get("verdict", "")).lower() == "phishing" else "⚠️"
        loc = " / ".join(x for x in (rec.get("country"), rec.get("isp")) if x)
        loc_txt = f" [{loc}]" if loc else ""
        lines.append(
            f"{icon} {rec.get('defanged')} ({rec.get('score')}/100){loc_txt}"
        )
    if len(domain_records) > max_items:
        lines.append(f"... และอีก {len(domain_records) - max_items} โดเมนในไฟล์ CSV")

    try:
        resp = requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={"chat_id": cid, "text": "\n".join(lines)},
            timeout=10,
        )
        if resp.status_code == 200:
            return {"sent": True}
        return {"sent": False, "reason": f"http_{resp.status_code}"}
    except Exception as e:
        return {"sent": False, "reason": str(e)}

def _capture_phishing_screenshots(
    evaluated_results: List[Dict[str, Any]],
    output_dir: str = os.path.join("data", "screenshots"),
    timestamp: Optional[str] = None,
    timeout_ms: int = 10000,
) -> List[str]:
    """แคปภาพหน้าจออัตโนมัติเฉพาะเว็บที่ตอบ HTTP 200 และถูกจัดเป็น Phishing"""
    targets = []
    for item in evaluated_results or []:
        if not isinstance(item, dict):
            continue
        if str(item.get("label") or "").strip().lower() != "phishing":
            continue
        liveness = (item.get("evidence") or {}).get("liveness") or {}
        status = liveness.get("http_status")
        domain = str(item.get("domain") or "").strip().lower()
        if domain and isinstance(status, int) and 200 <= status < 300:
            targets.append((item, domain, f"https://{domain}/"))

    if not targets:
        return []

    try:
        from playwright.sync_api import sync_playwright
    except Exception:
        print("⚠️ ข้ามการแคป Screenshot (ยังไม่ได้ติดตั้ง playwright)")
        return []

    os.makedirs(output_dir, exist_ok=True)
    ts = timestamp or datetime.now().strftime("%Y%m%d_%H%M%S")
    saved_paths: List[str] = []

    print(f"📸 กำลังแคปภาพหลักฐานเว็บ Phishing (HTTP 200) จำนวน {len(targets)} เว็บ...")
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            try:
                context = browser.new_context(
                    user_agent=DEFAULT_UA,
                    locale="th-TH",
                    viewport={"width": 1280, "height": 800},
                    ignore_https_errors=True,
                )
                for item, domain, url in targets:
                    safe_dom = re.sub(r"[^a-zA-Z0-9._-]", "_", domain)
                    shot_path = os.path.join(output_dir, f"{safe_dom}_{ts}.png")
                    page = context.new_page()
                    try:
                        page.goto(url, timeout=timeout_ms, wait_until="domcontentloaded")
                        page.wait_for_timeout(2000)
                        page.screenshot(path=shot_path, full_page=False)
                        item.setdefault("evidence", {})["screenshot_path"] = shot_path
                        saved_paths.append(shot_path)
                        print(f"   ✅ แคปสำเร็จ: {shot_path}")
                    except Exception as e:
                        item.setdefault("evidence", {})["screenshot_error"] = str(e)
                        print(f"   ⚠️ แคปไม่สำเร็จ ({domain}): {_short_fetch_error(e)}")
                    finally:
                        page.close()
                context.close()
            finally:
                browser.close()
    except Exception as e:
        print(f"⚠️ ไม่สามารถเปิด Chromium สำหรับแคป Screenshot ได้: {e}")

    return saved_paths

def _diff_new_iocs(
    target_domain: str,
    iocs_data: Dict[str, Any],
    data_dir: str = "data",
    timestamp: Optional[str] = None,
) -> Dict[str, Any]:
    """เทียบ IOC รอบนี้กับไฟล์ผลลัพธ์รอบก่อนหน้า เพื่อคัดเฉพาะโดเมนเสี่ยงที่เพิ่งโผล่มาใหม่"""
    safe_target = re.sub(r"[^a-zA-Z0-9._-]", "_", (target_domain or "").strip())
    pattern = os.path.join(data_dir, f"results_{safe_target}_*.json")
    prev_files = sorted(glob.glob(pattern), key=os.path.getmtime)

    current_domains = sorted(set(iocs_data.get("domains") or []))
    if not prev_files:
        return {
            "previous_report": None,
            "new_domains": current_domains,
            "defanged_new_domains": [_defang_ioc(d) for d in current_domains],
            "known_domains": [],
            "new_count": len(current_domains),
            "known_count": 0,
            "new_ioc_file": None,
        }

    latest_prev = prev_files[-1]
    prev_domains: Set[str] = set()
    try:
        with open(latest_prev, "r", encoding="utf-8") as f:
            prev_data = json.load(f)
        prev_iocs = prev_data.get("iocs") or {}
        for d in prev_iocs.get("domains") or []:
            if isinstance(d, str) and d.strip():
                prev_domains.add(d.strip().lower())
        if not prev_domains:
            for c in prev_data.get("candidates") or []:
                if isinstance(c, dict) and str(c.get("label") or "").lower() in ("phishing", "suspicious"):
                    dom = str(c.get("domain") or "").strip().lower()
                    if dom:
                        prev_domains.add(dom)
    except Exception:
        prev_domains = set()

    new_domains = sorted(d for d in current_domains if d not in prev_domains)
    known_domains = sorted(d for d in current_domains if d in prev_domains)

    new_ioc_file: Optional[str] = None
    if new_domains:
        ts = timestamp or datetime.now().strftime("%Y%m%d_%H%M%S")
        new_ioc_file = os.path.join(data_dir, f"ioc_new_{safe_target}_{ts}.txt")
        with open(new_ioc_file, "w", encoding="utf-8") as f:
            f.write(f"# Newly discovered risky domains for {target_domain}\n")
            f.write(f"# Compared against: {os.path.basename(latest_prev)}\n")
            f.write(f"# Generated at: {datetime.now(timezone.utc).isoformat()}\n\n")
            for d in new_domains:
                f.write(f"{d}\n")

    return {
        "previous_report": os.path.basename(latest_prev),
        "new_domains": new_domains,
        "defanged_new_domains": [_defang_ioc(d) for d in new_domains],
        "known_domains": known_domains,
        "new_count": len(new_domains),
        "known_count": len(known_domains),
        "new_ioc_file": new_ioc_file,
    }

def _scan_single_target(user_input: str) -> Optional[Dict[str, Any]]:
    started_at = datetime.now(timezone.utc).isoformat()

    try:
        official_url, official_domain = normalize_url(user_input)
        official_host = (urlparse(official_url).hostname or "").lower()
    except Exception as e:
        print(f"❌ URL ไม่ถูกต้อง ({user_input}): {e}")
        return None

    brand_label = _brand_label(official_domain)
    official_registrable = _registrable(official_domain)

    vt_key = os.getenv("VT_API_KEY", "").strip()
    otx_key = os.getenv("OTX_API_KEY", "").strip()
    sb_key = os.getenv("SAFE_BROWSING_API_KEY", "").strip()
    urlscan_key = os.getenv("URLSCAN_API_KEY", "").strip()
    phishtank_key = os.getenv("PHISHTANK_API_KEY", "").strip()
    ipqs_key = os.getenv("IPQS_API_KEY", "").strip()
    threatfox_key = os.getenv("THREATFOX_API_KEY", "").strip()
    enable_whois = _import_whois_available()

    print(f"🔍 กำลังดึงข้อมูลจากเว็บไซต์หลัก: {official_domain}")
    official_text, _, _, _ = fetch_text(
        official_url,
        timeout=OFFICIAL_FETCH_TIMEOUT,
        max_redirects=5,
        max_bytes=2 * 1024 * 1024,
        retries=2,
    )
    official_text = official_text or ""
    print("✅ ดึงข้อมูลเว็บไซต์หลักเสร็จแล้ว")

    # เก็บชุด favicon hash ของเว็บหลัก (ทั้ง <link rel="icon"> และ /favicon.ico)
    official_favicon_hashes = get_favicon_hashes(official_url, official_text)
    if not official_favicon_hashes:
        single_hash = get_favicon_hash(official_url, official_text)
        if single_hash is not None:
            official_favicon_hashes = {single_hash}

    print(f"🔎 กำลังค้นหาโดเมนที่น่าสงสัยสำหรับ: {official_domain}")
    candidates: List[Dict[str, Any]] = []
    discovery_info: Dict[str, Any] = {}

    try:
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                discovery_results = discover_domains(official_domain, offline_mode=False)
        except Exception as e:
            print(f"⚠️ Online discovery failed: {e}")
            print("🔄 Switching to offline mode...")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                discovery_results = discover_domains(official_domain, offline_mode=True)

        dns_analysis = discovery_results.get("dns_analysis", [])
        seen_dns_domains: Set[str] = set()

        for domain_info in dns_analysis:
            domain = (domain_info.get("domain") or "").strip().lower()
            dns_resolution = domain_info.get("dns_resolution") or {}
            if not domain or domain in seen_dns_domains:
                continue

            cand_registrable = _registrable(domain)
            if cand_registrable == official_registrable:
                seen_dns_domains.add(domain)
                continue

            if dns_resolution.get("resolves", False):
                seen_dns_domains.add(domain)

                if domain in discovery_results.get("typo_variations", []):
                    source = "typo_squatting"
                elif domain in discovery_results.get("thai_brand_patterns", []):
                    source = "thai_brand"
                elif domain in discovery_results.get("free_hosting_variations", []):
                    source = "free_hosting"
                elif domain in discovery_results.get("ai_variations", []):
                    source = "ai_powered"
                elif domain in discovery_results.get("advanced_patterns", []):
                    source = "advanced_patterns"
                elif domain in discovery_results.get("ml_patterns", []):
                    source = "ml_enhanced"
                elif any(
                    d.get("domain") == domain
                    for d in discovery_results.get("feed_domains", [])
                ):
                    source = "threat_feed"
                elif any(
                    d.get("domain") == domain
                    for d in discovery_results.get("certificate_domains", [])
                ):
                    source = "certificate_transparency"
                elif any(
                    d.get("domain") == domain
                    for d in discovery_results.get("urlscan_domains", [])
                ):
                    source = "urlscan"
                else:
                    source = "unknown"

                if source in ("urlscan", "unknown") and not _has_brand_token(
                    domain, brand_label
                ):
                    continue

                geo_data = (
                    domain_info.get("geolocation_analysis") or {}
                ).get("geolocation_data") or []
                proxy_hosting = any(g.get("is_proxy") for g in geo_data if isinstance(g, dict))

                candidates.append(
                    {
                        "domain": domain,
                        "source": source,
                        "suspicious_score": domain_info.get("suspicious_score", 0),
                        "risk_level": domain_info.get("risk_level", "MINIMAL"),
                        "ml_score": domain_info.get("ml_score", 0),
                        "historical_score": domain_info.get("historical_score", 0),
                        "geolocation_score": domain_info.get("geolocation_score", 0),
                        "proxy_hosting": proxy_hosting,
                        "dns_resolves": True,
                        "ip_addresses": dns_resolution.get("ip_addresses", []),
                    }
                )

        discovery_info = discovery_results
    except Exception as e:
        print(f"⚠️ ระบบค้นหาแบบครอบคลุมล้มเหลว: {e}")
        discovery_info = {"candidates": []}
        candidates = []

    # Optional URLScan discovery
    if urlscan_key:
        try:
            us = search_urlscan_domain(official_domain, urlscan_key)
            if isinstance(us, dict):
                details = us.get("details") or {}
                discovery_info.setdefault("providers", {})["urlscan"] = details
                seen_domains = {c.get("domain") for c in candidates}

                for u in details.get("sample_urls") or []:
                    try:
                        h = (urlparse(u).hostname or "").lower()
                        reg = _registrable(h)
                        if (
                            not reg
                            or reg == official_registrable
                            or reg in seen_domains
                            or not _has_brand_token(reg, brand_label)
                        ):
                            continue
                        ip = _resolve_ip(reg)
                        if ip:
                            candidates.append(
                                {
                                    "domain": reg,
                                    "source": "urlscan",
                                    "dns_resolves": True,
                                    "ip_addresses": [ip],
                                }
                            )
                            seen_domains.add(reg)
                    except Exception:
                        continue
        except Exception:
            pass

    # Load whitelist.txt (skip known-safe / partner domains)
    whitelist_domains = _load_whitelist()
    whitelisted_skipped: List[str] = []
    if whitelist_domains:
        print(f"🛡️ โหลด Whitelist แล้ว {len(whitelist_domains)} โดเมน (whitelist.txt)")

    # Final dedupe & relevance sort
    filtered_candidates: List[Dict[str, Any]] = []
    seen_candidate_keys: Set[str] = set()
    for cand in candidates:
        d = (cand.get("domain") or "").strip().lower().rstrip(".")
        src = cand.get("source", "unknown")
        if not _valid_candidate_domain(d):
            continue
        reg = _registrable(d)
        if not reg or reg == official_registrable:
            continue
        if _is_whitelisted(d, whitelist_domains):
            if d not in whitelisted_skipped:
                whitelisted_skipped.append(d)
            continue
        dedupe_key = d if _is_free_hosting(d) else reg
        if dedupe_key in seen_candidate_keys:
            continue
        relevance = _candidate_relevance(d, brand_label, src)
        if src in ("urlscan", "unknown") and relevance < 40:
            continue
        cand["domain"] = d
        cand["discovery_relevance"] = relevance
        filtered_candidates.append(cand)
        seen_candidate_keys.add(dedupe_key)

    candidates = sorted(
        filtered_candidates,
        key=lambda c: (
            c.get("discovery_relevance", 0),
            c.get("suspicious_score", 0),
            c.get("ml_score", 0),
        ),
        reverse=True,
    )

    if whitelisted_skipped:
        preview = ", ".join(whitelisted_skipped[:5])
        more = f" (+อีก {len(whitelisted_skipped) - 5})" if len(whitelisted_skipped) > 5 else ""
        print(f"⏭️ ข้ามโดเมนใน Whitelist {len(whitelisted_skipped)} โดเมน: {preview}{more}")
    print(f"📋 พบโดเมนที่น่าสงสัยทั้งหมด {len(candidates)} โดเมน")
    print(f"\n🔍 กำลังตรวจสอบโดเมน {len(candidates)} โดเมน...")

    candidate_workers = min(6, max(1, len(candidates)))
    results_by_index: List[Optional[Dict[str, Any]]] = [None] * len(candidates)
    skipped_count = 0
    skipped_registered: List[Dict[str, Any]] = []

    with ThreadPoolExecutor(max_workers=candidate_workers) as executor:
        future_map = {
            executor.submit(
                _process_candidate,
                cand,
                official_url,
                official_domain,
                official_registrable,
                official_host,
                official_favicon_hashes,
                official_text,
                brand_label,
                vt_key,
                otx_key,
                sb_key,
                phishtank_key,
                ipqs_key,
                threatfox_key,
                urlscan_key,
                enable_whois,
            ): i
            for i, cand in enumerate(candidates)
        }

        completed = 0
        for future in as_completed(future_map):
            idx = future_map[future]
            completed += 1
            cand_domain = candidates[idx].get("domain", "")

            try:
                result = future.result()
                if result and not result.get("_skipped"):
                    results_by_index[idx] = result
                    with PRINT_LOCK:
                        print(f"  [{completed}/{len(candidates)}] ตรวจสอบ: {cand_domain}")
                        for step in result.get("_console_steps", []):
                            print(f"    {step}")
                elif result and result.get("_skipped"):
                    skipped_count += 1
                    results_by_index[idx] = None
                    skipped_registered.append(
                        {
                            "domain": cand_domain,
                            "source": candidates[idx].get("source", "unknown"),
                            "resolved_ip": result.get("resolved_ip")
                            or (candidates[idx].get("ip_addresses") or [None])[0],
                            "reason": result.get("_skip_reason", "ไม่ผ่านตัวกรอง"),
                        }
                    )
                    with PRINT_LOCK:
                        print(
                            f"  [{completed}/{len(candidates)}] ⏭️ ตัดออก: {cand_domain} "
                            f"({result.get('_skip_reason', 'ไม่ผ่านตัวกรอง')})"
                        )
                else:
                    results_by_index[idx] = None
            except Exception as e:
                with PRINT_LOCK:
                    print(
                        f"  [{completed}/{len(candidates)}] ⏭️ ตรวจสอบไม่สำเร็จ: "
                        f"{cand_domain} ({_short_fetch_error(e)})"
                    )
                results_by_index[idx] = None

    results = [r for r in results_by_index if r is not None]
    for r in results:
        r.pop("_console_steps", None)

    results.sort(key=lambda r: r.get("score", 0), reverse=True)

    summary = {
        "total_discovered": len(candidates),
        "total_candidates": len(results),
        "skipped": skipped_count,
        "phishing": sum(1 for r in results if r.get("label") == "Phishing"),
        "suspicious": sum(1 for r in results if r.get("label") == "Suspicious"),
        "benign": sum(1 for r in results if r.get("label") == "Benign"),
    }

    data_dir = "data"
    os.makedirs(data_dir, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_target = re.sub(r"[^a-zA-Z0-9._-]", "_", official_domain)
    filename = os.path.join(data_dir, f"results_{safe_target}_{timestamp}.json")

    # แคป Screenshot หลักฐานอัตโนมัติ (เฉพาะเว็บ Phishing ที่ตอบ HTTP 200)
    screenshot_paths = _capture_phishing_screenshots(
        results,
        output_dir=os.path.join(data_dir, "screenshots"),
        timestamp=timestamp,
    )

    # สกัดและ Export IOC (เฉพาะ Phishing / Suspicious) สำหรับทีม SOC
    iocs_data = _extract_iocs(results)

    # เทียบ IOC รอบนี้กับไฟล์รอบก่อนหน้าเพื่อคัดเฉพาะโดเมนเสี่ยงที่เพิ่งโผล่มาใหม่
    diff_info = _diff_new_iocs(
        official_domain,
        iocs_data,
        data_dir=data_dir,
        timestamp=timestamp,
    )
    iocs_data["diff"] = diff_info

    ioc_files = _export_ioc_files(
        iocs_data,
        official_domain,
        output_dir=data_dir,
        timestamp=timestamp,
    )
    if diff_info.get("new_ioc_file"):
        ioc_files["new_only_txt"] = diff_info["new_ioc_file"]

    telegram_status = _send_telegram_alert(official_domain, summary, iocs_data)

    finished_at = datetime.now(timezone.utc).isoformat()
    out: Dict[str, Any] = {
        "brand": official_domain,
        "normalized_url": official_url,
        "candidates": results,
        "iocs": iocs_data,
        "meta": {
            "discovery": discovery_info,
            "skipped_registered_domains": skipped_registered,
            "whitelisted_skipped": whitelisted_skipped,
            "summary": summary,
            "ioc_exports": ioc_files,
            "screenshots": screenshot_paths,
            "telegram_alert": telegram_status,
            "timestamps": {
                "started_at": started_at,
                "finished_at": finished_at,
            },
        },
    }

    print(f"\n💾 กำลังบันทึกผลลัพธ์ลงไฟล์ {filename}...")
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)

    ioc_summary = iocs_data.get("summary", {})
    print("✅ บันทึกผลลัพธ์เสร็จแล้ว!")
    print(f"📁 ไฟล์รายงาน JSON: {filename}")
    print(f"📄 ไฟล์ IOC (CSV): {ioc_files['csv']}")
    print(f"🚫 ไฟล์ IOC Blocklist (TXT): {ioc_files['txt']}")
    if diff_info.get("new_ioc_file"):
        print(f"🆕 ไฟล์ IOC ใหม่เฉพาะรอบนี้ (TXT): {diff_info['new_ioc_file']}")
    print("\n📈 สรุปผลการตรวจสอบ:")
    print(f"   - โดเมนที่ค้นพบทั้งหมด: {summary['total_discovered']} (ตัดออก/ไม่ผ่านเกณฑ์: {summary['skipped']})")
    print(f"   - โดเมนที่ประเมินผล: {summary['total_candidates']}")
    print(f"   - 🚨 ฟิชชิ่ง: {summary['phishing']}")
    print(f"   - ⚠️ น่าสงสัย: {summary['suspicious']}")
    print(f"   - ✅ ปลอดภัย: {summary['benign']}")
    print(
        f"   - 🎯 IOC ที่สกัดได้: {ioc_summary.get('total_iocs', 0)} รายการ "
        f"(Domain: {ioc_summary.get('unique_domains', 0)}, "
        f"URL: {ioc_summary.get('unique_urls', 0)}, "
        f"IP: {ioc_summary.get('unique_ips', 0)}, "
        f"SSL SHA-256: {ioc_summary.get('unique_ssl_sha256', 0)})"
    )
    if diff_info.get("previous_report"):
        print(
            f"   - 🆕 เทียบกับรอบก่อน ({diff_info['previous_report']}): "
            f"โดเมนเสี่ยงใหม่ {diff_info['new_count']} | เดิม {diff_info['known_count']}"
        )
    if screenshot_paths:
        print(f"   - 📸 แคปภาพหลักฐาน Phishing (HTTP 200): {len(screenshot_paths)} ภาพ -> {os.path.join(data_dir, 'screenshots')}")
    if telegram_status.get("sent"):
        print("   - 📲 ส่งแจ้งเตือน IOC เข้า Telegram เรียบร้อยแล้ว")

    return {
        "brand": official_domain,
        "summary": summary,
        "ioc_records": iocs_data.get("records") or [],
        "new_domains": diff_info.get("new_domains") or [],
        "files": ioc_files,
        "json_file": filename,
    }


def _run_batch(batch_file: str) -> None:
    if not os.path.exists(batch_file):
        print(f"❌ ไม่พบไฟล์รายการโดเมน: {batch_file}")
        return

    targets: List[str] = []
    with open(batch_file, "r", encoding="utf-8-sig") as f:
        for line in f:
            raw = line.strip()
            if not raw or raw.startswith("#"):
                continue
            targets.append(raw)

    if not targets:
        print(f"❌ ไม่มีรายชื่อโดเมนในไฟล์ {batch_file}")
        return

    print(f"📦 โหมด Batch Scan: พบเป้าหมายทั้งหมด {len(targets)} แบรนด์จาก {batch_file}")
    print("=" * 60)

    all_ioc_rows: List[Dict[str, Any]] = []
    batch_summaries: List[Dict[str, Any]] = []

    for idx, target in enumerate(targets, start=1):
        print(f"\n[{idx}/{len(targets)}] 🎯 เริ่มสแกนเป้าหมาย: {target}")
        print("-" * 60)
        res = _scan_single_target(target)
        if not res:
            continue
        batch_summaries.append(res)
        for rec in res.get("ioc_records") or []:
            row = dict(rec)
            row["target_brand"] = res["brand"]
            all_ioc_rows.append(row)

    data_dir = "data"
    os.makedirs(data_dir, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    master_csv = os.path.join(data_dir, f"batch_ioc_{ts}.csv")

    with open(master_csv, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "target_brand",
                "type",
                "indicator",
                "defanged",
                "verdict",
                "score",
                "http_status",
                "discovery_source",
                "sources",
                "asn",
                "isp",
                "country",
                "tls_sha256",
                "observed_at",
            ],
        )
        writer.writeheader()
        for row in all_ioc_rows:
            writer.writerow(row)

    total_phish = sum(b["summary"]["phishing"] for b in batch_summaries)
    total_susp = sum(b["summary"]["suspicious"] for b in batch_summaries)
    total_new = sum(len(b["new_domains"]) for b in batch_summaries)

    print("\n" + "=" * 60)
    print(f"🏁 Batch Scan เสร็จสิ้น ({len(batch_summaries)}/{len(targets)} แบรนด์)")
    print(f"   - 🚨 ฟิชชิ่งรวม: {total_phish} | ⚠️ น่าสงสัยรวม: {total_susp} | 🆕 โดเมนเสี่ยงใหม่: {total_new}")
    print(f"   - 📄 ไฟล์รวม IOC ทั้งหมด (CSV): {master_csv}")


def main():
    parser = argparse.ArgumentParser(
        description="ระบบตรวจจับเว็บไซต์ฟิชชิ่งและสกัด IOC เชิงรุกสำหรับทีม SOC"
    )
    parser.add_argument(
        "--domain",
        "-d",
        help="ระบุโดเมนเป้าหมายตรง ๆ โดยไม่ต้องพิมพ์ตอนรัน (เช่น --domain kasikornbank.com)",
    )
    parser.add_argument(
        "--batch",
        "-b",
        help="ระบุไฟล์รายชื่อโดเมนหลายแบรนด์เพื่อสแกนพร้อมกัน (เช่น --batch targets.txt)",
    )
    args = parser.parse_args()

    print("🚀 เริ่มต้นระบบตรวจจับเว็บไซต์ฟิชชิ่ง")
    print("=" * 50)

    if args.batch:
        _run_batch(args.batch)
        return

    if args.domain:
        _scan_single_target(args.domain.strip())
        return

    try:
        user_input = input("🔗 กรุณาใส่ URL ของแบรนด์ที่ต้องการตรวจสอบ: ").strip()
    except EOFError:
        user_input = ""

    if not user_input:
        print("❌ ไม่ได้ระบุ URL")
        return

    _scan_single_target(user_input)


if __name__ == "__main__":
    main()