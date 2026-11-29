"""
Advanced analysis functions for enhanced phishing detection.
"""
from collections import Counter
import datetime
from difflib import SequenceMatcher
import math
import re
import socket
import ssl
from typing import Dict, Any, Optional, List, Set
from urllib.parse import urlparse

import requests
import tldextract
from bs4 import BeautifulSoup

from .utils.http import DEFAULT_HEADERS, fetch_text
from .utils.text import extract_title, strip_html, tokenize_words

_URL_SHORTENERS = (
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "cutt.ly",
    "rb.gy",
    "is.gd",
    "shorturl.at",
    "rebrand.ly",
    "lin.ee",
    "goo.gl",
    "ow.ly",
    "tiny.cc",
)

_EXFIL_HOSTS = (
    "api.telegram.org",
    "discord.com/api/webhooks",
    "discordapp.com/api/webhooks",
    "formspree.io",
    "getform.io",
    "docs.google.com/forms",
    "webhook.site",
)

_THAI_CREDENTIAL_RE = re.compile(
    r"(?:pass(?:word|wd|code)?|รหัสผ่าน|รหัส\s*pin|\bpin\b|\botp\b|"
    r"รหัสยืนยัน|เลขบัตรประชาชน|บัตรประชาชน|เลขบัญชี|หมายเลขบัตร|\bcvv\b|\bcvc\b)",
    re.IGNORECASE,
)


def _clean_domain(raw: str) -> str:
    text = (raw or "").strip().lower()
    if not text:
        return ""
    if "://" in text:
        host = urlparse(text).hostname or ""
    else:
        host = text.split("/", 1)[0].split(":", 1)[0]
    return host.strip(".")


def _registrable_domain(host_or_url: str) -> str:
    ext = tldextract.extract(host_or_url or "")
    dom = getattr(ext, "top_domain_under_public_suffix", "") or getattr(
        ext, "registered_domain", ""
    )
    return (dom or "").lower()


def calculate_url_entropy(url: str) -> float:
    """Calculate Shannon entropy of URL for randomness detection."""
    if not url:
        return 0.0

    char_counts: Dict[str, int] = {}
    for char in url:
        char_counts[char] = char_counts.get(char, 0) + 1

    entropy = 0.0
    url_len = len(url)
    for count in char_counts.values():
        probability = count / url_len
        if probability > 0:
            entropy -= probability * math.log2(probability)

    return entropy


def analyze_ssl_certificate(domain: str) -> Dict[str, Any]:
    """Analyze SSL certificate for suspicious patterns (UTC-safe)."""
    result: Dict[str, Any] = {
        "valid": False,
        "self_signed": False,
        "expired": False,
        "issuer": None,
        "subject": None,
        "cert_age_days": None,
        "issues": [],
    }

    clean_dom = _clean_domain(domain)
    if not clean_dom:
        result["issues"].append("Empty domain")
        return result

    try:
        context = ssl.create_default_context()
        with socket.create_connection((clean_dom, 443), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=clean_dom) as ssock:
                cert = ssock.getpeercert() or {}

                result["valid"] = True
                result["issuer"] = cert.get("issuer")
                result["subject"] = cert.get("subject")

                issuer = cert.get("issuer", ())
                subject = cert.get("subject", ())
                if issuer and issuer == subject:
                    result["self_signed"] = True
                    result["issues"].append("Self-signed certificate")

                now_utc = datetime.datetime.now(datetime.timezone.utc)

                not_after = cert.get("notAfter")
                if not_after:
                    expire_date = datetime.datetime.strptime(
                        not_after, "%b %d %H:%M:%S %Y %Z"
                    ).replace(tzinfo=datetime.timezone.utc)
                    if expire_date < now_utc:
                        result["expired"] = True
                        result["issues"].append("Certificate expired")

                not_before = cert.get("notBefore")
                if not_before:
                    start_date = datetime.datetime.strptime(
                        not_before, "%b %d %H:%M:%S %Y %Z"
                    ).replace(tzinfo=datetime.timezone.utc)
                    result["cert_age_days"] = max(0, (now_utc - start_date).days)
    except Exception as e:
        result["issues"].append(f"SSL error: {str(e)}")

    return result


def analyze_redirect_chain(url: str, max_redirects: int = 10) -> Dict[str, Any]:
    """Analyze redirect chain for suspicious patterns."""
    result: Dict[str, Any] = {
        "redirects": [],
        "final_url": url,
        "redirect_count": 0,
        "suspicious": False,
        "issues": [],
    }

    try:
        with requests.Session() as session:
            session.headers.update(DEFAULT_HEADERS)
            session.max_redirects = max_redirects

            response = session.get(url, timeout=15, allow_redirects=True)
            result["final_url"] = response.url
            result["redirect_count"] = len(response.history)

            orig_reg = _registrable_domain(url)
            final_reg = _registrable_domain(response.url)

            for i, resp in enumerate(response.history):
                loc = resp.headers.get("Location", "")
                result["redirects"].append(
                    {
                        "status": resp.status_code,
                        "url": resp.url,
                        "location": loc,
                    }
                )
                hop_host = (urlparse(resp.url).hostname or "").lower()
                loc_host = (urlparse(loc).hostname or "").lower() if "://" in loc else ""

                if any(
                    s == hop_host or hop_host.endswith(f".{s}")
                    or s == loc_host or loc_host.endswith(f".{s}")
                    for s in _URL_SHORTENERS
                ):
                    result["suspicious"] = True
                    result["issues"].append(f"Redirect {i + 1}: URL shortener detected")

                if resp.status_code in (301, 302) and not loc:
                    result["issues"].append(f"Redirect {i + 1}: Missing Location header")

            if orig_reg and final_reg and orig_reg != final_reg:
                result["issues"].append(
                    f"Cross-domain redirect: {orig_reg} -> {final_reg}"
                )

            if result["redirect_count"] > 3:
                result["suspicious"] = True
                result["issues"].append(
                    f"Too many redirects ({result['redirect_count']})"
                )
    except Exception as e:
        result["issues"].append(f"Redirect analysis error: {str(e)}")

    return result


def detect_javascript_obfuscation(html_content: str) -> Dict[str, Any]:
    """Detect high-confidence JavaScript obfuscation / phishing evasion patterns.

    Avoids false positives on Thai Unicode escapes (\\u0e..) and standard minified JS.
    """
    result: Dict[str, Any] = {
        "obfuscated": False,
        "suspicious_patterns": [],
        "obfuscation_score": 0.0,
    }

    if not html_content:
        return result

    # สัญญาณ obfuscation จริงที่พบใน phishing kit / malware
    strong_patterns = [
        ("dean_edwards_packer", r"eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e", 1),
        ("eval_decode", r"eval\s*\(\s*(?:atob|unescape|decodeURIComponent)\s*\(", 1),
        ("doc_write_decode", r"document\.write\s*\(\s*(?:unescape|atob|decodeURIComponent)\s*\(", 1),
        ("function_constructor_decode", r"new\s+Function\s*\(\s*(?:atob|unescape)", 1),
        ("js_obfuscator_vars", r"\b_0x[0-9a-f]{4,}\b", 5),
        ("fromcharcode_chain", r"String\.fromCharCode\s*\((?:\s*\d+\s*,){5,}", 1),
        ("heavy_hex_escape", r"(?:\\x[0-9a-fA-F]{2}){8,}", 2),
        ("exfil_endpoint_in_js", r"api\.telegram\.org/bot|discord(?:app)?\.com/api/webhooks", 1),
    ]

    script_blocks = re.findall(
        r"<script[^>]*>(.*?)</script>", html_content, re.DOTALL | re.IGNORECASE
    )

    triggered_types: Set[str] = set()
    total_weight = 0.0

    for script_block in script_blocks:
        body = script_block.strip()
        if not body:
            continue

        for name, pattern, min_matches in strong_patterns:
            matches = re.findall(pattern, body, re.IGNORECASE)
            if len(matches) >= min_matches:
                triggered_types.add(name)
                # แพ็คเกอร์, eval+decode, หรือ exfil webhook ให้คะแนนแรงทันที
                total_weight += 0.6 if name in (
                    "dean_edwards_packer",
                    "eval_decode",
                    "doc_write_decode",
                    "exfil_endpoint_in_js",
                ) else 0.35
                result["suspicious_patterns"].append(
                    {
                        "name": name,
                        "pattern": pattern,
                        "matches": len(matches),
                        "sample": body[:200] + "..." if len(body) > 200 else body,
                    }
                )

    result["obfuscation_score"] = round(min(1.0, total_weight), 3)
    result["obfuscated"] = result["obfuscation_score"] >= 0.5 or len(triggered_types) >= 2
    return result


def analyze_form_behavior(html_content: str, page_url: str = "") -> Dict[str, Any]:
    """Analyze form behavior for real credential-phishing patterns.

    Does NOT flag standard CSRF hidden tokens or normal relative form actions.
    """
    result: Dict[str, Any] = {
        "forms_found": 0,
        "suspicious_forms": 0,
        "password_fields": 0,
        "suspicious_actions": [],
        "issues": [],
    }

    if not html_content:
        return result

    try:
        soup = BeautifulSoup(html_content, "lxml")
        forms = soup.find_all("form")
        result["forms_found"] = len(forms)
        page_reg_dom = _registrable_domain(page_url) if page_url else ""

        for form in forms:
            form_suspicious = False

            password_fields = form.find_all(
                "input", {"type": re.compile(r"^password$", re.I)}
            )
            result["password_fields"] += len(password_fields)

            # ตรวจว่าฟอร์มนี้มีช่องเก็บข้อมูลลับแบบไทย/ธนาคารหรือไม่ (PIN, OTP, บัตรประชาชน, บัตรเครดิต)
            has_sensitive_input = bool(password_fields)
            if not has_sensitive_input:
                for inp in form.find_all("input"):
                    inp_type = str(inp.get("type") or "text").lower()
                    if inp_type in ("hidden", "submit", "button", "checkbox", "radio"):
                        continue
                    blob = " ".join(
                        str(inp.get(k) or "")
                        for k in ("name", "id", "placeholder", "aria-label")
                    )
                    if blob and _THAI_CREDENTIAL_RE.search(blob):
                        has_sensitive_input = True
                        break

            action = str(form.get("action") or "").strip()
            lower_action = action.lower()

            if action:
                # 1. ส่งข้อมูลออกไปยัง webhook / form service ที่ฟิชชิ่งใช้ขโมยข้อมูล
                if any(ex in lower_action for ex in _EXFIL_HOSTS) or lower_action.startswith("mailto:"):
                    form_suspicious = True
                    result["suspicious_actions"].append(f"Exfiltration form action: {action}")

                # 2. ส่งข้อมูลลับผ่าน HTTP แบบไม่เข้ารหัส
                if has_sensitive_input and lower_action.startswith("http://"):
                    form_suspicious = True
                    result["suspicious_actions"].append(
                        f"Insecure HTTP credential submission: {action}"
                    )

                # 3. ส่งข้อมูลลับข้าม registrable domain ไปยังโดเมนอื่น
                if has_sensitive_input and page_reg_dom and lower_action.startswith(("http://", "https://")):
                    action_reg_dom = _registrable_domain(action)
                    if action_reg_dom and action_reg_dom != page_reg_dom:
                        form_suspicious = True
                        result["suspicious_actions"].append(
                            f"Cross-domain credential submission: {page_reg_dom} -> {action_reg_dom}"
                        )

            # 4. JS onsubmit ที่ใช้ eval / atob / ยิงไป Telegram/Discord
            onsubmit = str(form.get("onsubmit") or "")
            if onsubmit and re.search(
                r"eval\s*\(|atob\s*\(|api\.telegram\.org|discord(?:app)?\.com/api/webhooks",
                onsubmit,
                re.IGNORECASE,
            ):
                form_suspicious = True
                result["suspicious_actions"].append("Suspicious JavaScript form submission")

            if form_suspicious:
                result["suspicious_forms"] += 1

        if result["suspicious_forms"] > 0:
            result["issues"].append(f"{result['suspicious_forms']} suspicious forms detected")
        if result["password_fields"] > 2:
            result["issues"].append("Multiple password fields detected")
    except Exception as e:
        result["issues"].append(f"Form analysis error: {str(e)}")

    return result


def analyze_dns_records(domain: str) -> Dict[str, Any]:
    """Analyze DNS records for suspicious patterns with bounded timeouts."""
    result: Dict[str, Any] = {
        "mx_records": [],
        "txt_records": [],
        "ns_records": [],
        "issues": [],
        "suspicious": False,
    }

    clean_dom = _clean_domain(domain)
    if not clean_dom:
        result["issues"].append("Empty domain")
        return result

    # เช็ค NS/MX บน registrable domain ด้วย เพื่อไม่ให้ subdomain ปกติโดนฟ้องผิด
    apex_dom = _registrable_domain(clean_dom) or clean_dom

    try:
        import dns.resolver

        resolver = dns.resolver.Resolver()
        resolver.timeout = 3.0
        resolver.lifetime = 5.0

        try:
            mx_records = resolver.resolve(apex_dom, "MX")
            result["mx_records"] = [str(mx) for mx in mx_records]
        except Exception:
            result["issues"].append("No MX records found")

        try:
            txt_records = resolver.resolve(apex_dom, "TXT")
            result["txt_records"] = [str(txt) for txt in txt_records]
        except Exception:
            pass

        try:
            ns_records = resolver.resolve(apex_dom, "NS")
            result["ns_records"] = [str(ns) for ns in ns_records]
        except Exception:
            result["issues"].append("No NS records found")

        if not result["mx_records"] and not result["txt_records"]:
            result["suspicious"] = True
            result["issues"].append("No email-related DNS records (MX/TXT)")

        for ns in result["ns_records"]:
            if any(
                susp in ns.lower()
                for susp in ("freedns", "afraid.org", "duckdns", "no-ip", "ddns", "dynamic")
            ):
                result["suspicious"] = True
                result["issues"].append(f"Dynamic/free DNS nameserver: {ns}")
    except Exception as e:
        result["issues"].append(f"DNS analysis error: {str(e)}")

    return result


def _extract_dom_signature(html: str) -> Set[str]:
    """Extract lightweight DOM tag + CSS class tokens for layout similarity."""
    if not html:
        return set()
    soup = BeautifulSoup(html, "lxml")
    tokens: Set[str] = set()
    tag_counts = Counter(tag.name for tag in soup.find_all(True))
    for tag, cnt in tag_counts.items():
        # bucket count เพื่อไม่ให้จำนวนต่างกันเล็กน้อยทำให้ไม่ตรง
        bucket = 1 if cnt == 1 else (2 if cnt <= 5 else (3 if cnt <= 20 else 4))
        tokens.add(f"tag:{tag}:{bucket}")
    for el in soup.find_all(class_=True):
        classes = el.get("class") or []
        for cls in classes:
            c = str(cls).strip().lower()
            if len(c) >= 3 and len(tokens) < 300:
                tokens.add(f"cls:{c}")
    return tokens


def _jaccard(a: Set[str], b: Set[str]) -> float:
    if not a or not b:
        return 0.0
    union = len(a | b)
    return len(a & b) / union if union else 0.0


def calculate_visual_similarity(
    official_url: str,
    candidate_url: str,
    official_html: Optional[str] = None,
    candidate_html: Optional[str] = None,
) -> Optional[float]:
    """Calculate content + title + DOM/CSS structural similarity (Thai-aware).

    Returns a score in [0.0, 1.0], or None if neither HTML could be fetched.
    """
    try:
        if official_html is None and official_url:
            official_html, _, _, _ = fetch_text(official_url, timeout=8, retries=0)
        if candidate_html is None and candidate_url:
            candidate_html, _, _, _ = fetch_text(candidate_url, timeout=8, retries=0)

        if not official_html or not candidate_html:
            return 0.0

        # 1. Text similarity (รองรับทั้งอังกฤษและไทยด้วย 3-gram จาก tokenize_words)
        off_tokens = set(tokenize_words(strip_html(official_html)))
        cand_tokens = set(tokenize_words(strip_html(candidate_html)))
        text_sim = _jaccard(off_tokens, cand_tokens)

        # 2. Title similarity
        off_title = extract_title(official_html).lower()
        cand_title = extract_title(candidate_html).lower()
        title_sim = (
            SequenceMatcher(None, off_title, cand_title).ratio()
            if off_title and cand_title
            else 0.0
        )

        # 3. DOM / CSS layout similarity
        dom_sim = _jaccard(
            _extract_dom_signature(official_html),
            _extract_dom_signature(candidate_html),
        )

        combined = (0.45 * text_sim) + (0.20 * title_sim) + (0.35 * dom_sim)
        return round(min(1.0, max(0.0, combined)), 4)
    except Exception:
        return None


def comprehensive_analysis(
    url: str, domain: str, html_content: str = None
) -> Dict[str, Any]:
    """Perform comprehensive analysis of a URL/domain."""
    result: Dict[str, Any] = {
        "url_entropy": calculate_url_entropy(url),
        "ssl_analysis": analyze_ssl_certificate(domain),
        "redirect_analysis": analyze_redirect_chain(url),
        "dns_analysis": analyze_dns_records(domain),
        "javascript_analysis": detect_javascript_obfuscation(html_content or ""),
        "form_analysis": analyze_form_behavior(html_content or "", page_url=url),
    }

    suspicious_indicators = 0

    if result["url_entropy"] > 4.5:
        suspicious_indicators += 1
    if result["ssl_analysis"]["issues"]:
        suspicious_indicators += 1
    if result["redirect_analysis"]["suspicious"]:
        suspicious_indicators += 1
    if result["dns_analysis"]["suspicious"]:
        suspicious_indicators += 1
    if result["javascript_analysis"]["obfuscated"]:
        suspicious_indicators += 1
    if result["form_analysis"]["suspicious_forms"] > 0:
        suspicious_indicators += 1

    result["suspicious_score"] = round(suspicious_indicators / 6.0, 4)
    result["overall_assessment"] = (
        "High Risk" if result["suspicious_score"] > 0.5 else "Low Risk"
    )

    return result