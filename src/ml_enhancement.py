"""
Machine Learning enhancements for phishing detection (Thai-market & modern-web calibrated).
"""
import math
import re
from typing import Dict, Any, List, Tuple
from urllib.parse import urlparse

import tldextract

from .utils.text import (
    KEYWORD_RE,
    extract_title,
    has_homoglyphs,
    strip_html,
)

_COMMON_TLDS = {
    "com", "org", "net", "edu", "gov",
    "th", "co.th", "or.th", "go.th", "ac.th", "in.th", "net.th",
}

_SUSPICIOUS_TLDS = (
    ".tk", ".ml", ".ga", ".cf", ".gq",
    ".top", ".xyz", ".vip", ".icu", ".click", ".buzz", ".work",
)

_FREE_HOSTING_SUFFIXES = (
    "web.app", "firebaseapp.com", "pages.dev", "workers.dev",
    "netlify.app", "vercel.app", "github.io", "gitlab.io",
    "blogspot.com", "wixsite.com", "wordpress.com", "weebly.com",
    "sites.google.com", "000webhostapp.com", "herokuapp.com",
)

_THAI_CREDENTIAL_INPUT_RE = re.compile(
    r"(?:pass(?:word|wd|code)?|รหัสผ่าน|รหัส\s*pin|\bpin\b|\botp\b|"
    r"รหัสยืนยัน|เลขบัตรประชาชน|บัตรประชาชน|เลขบัญชี|หมายเลขบัตร|\bcvv\b|\bcvc\b)",
    re.IGNORECASE,
)

_EXFIL_RE = re.compile(
    r"api\.telegram\.org/bot|discord(?:app)?\.com/api/webhooks|"
    r"formspree\.io|getform\.io|webhook\.site",
    re.IGNORECASE,
)

_STRONG_OBFUSCATION_RE = re.compile(
    r"eval\s*\(\s*(?:atob|unescape|decodeURIComponent|function\s*\(\s*p\s*,\s*a)|"
    r"document\.write\s*\(\s*(?:unescape|atob)|"
    r"String\.fromCharCode\s*\((?:\s*\d+\s*,){5,}|"
    r"\b_0x[0-9a-f]{4,}\b",
    re.IGNORECASE,
)


def _ensure_scheme(url: str) -> str:
    u = (url or "").strip()
    if u and not u.startswith(("http://", "https://")):
        return f"https://{u}"
    return u


def extract_advanced_features(
    url: str, domain: str, html_content: str = None
) -> Dict[str, Any]:
    """Extract advanced URL, domain, and HTML features (Thai-aware)."""
    features: Dict[str, Any] = {}
    features.update(_extract_url_features(url))
    features.update(_extract_domain_features(domain))
    if html_content:
        features.update(_extract_html_features(html_content))
    return features


def _extract_url_features(url: str) -> Dict[str, Any]:
    """Extract URL-based features."""
    features: Dict[str, Any] = {}
    try:
        norm_url = _ensure_scheme(url)
        parsed = urlparse(norm_url)
        host = (parsed.hostname or "").lower()

        features["url_length"] = len(norm_url)
        features["domain_length"] = len(host)
        features["path_length"] = len(parsed.path)
        features["query_length"] = len(parsed.query)

        features["num_dots"] = norm_url.count(".")
        features["num_hyphens"] = norm_url.count("-")
        features["num_underscores"] = norm_url.count("_")
        features["num_slashes"] = norm_url.count("/")
        features["num_question_marks"] = norm_url.count("?")
        features["num_equals"] = norm_url.count("=")
        features["num_ampersands"] = norm_url.count("&")

        features["uses_https"] = 1 if parsed.scheme == "https" else 0
        features["uses_http"] = 1 if parsed.scheme == "http" else 0

        features["has_port"] = 1 if parsed.port else 0
        features["port_number"] = parsed.port or 0

        features["has_path"] = 1 if parsed.path and parsed.path != "/" else 0
        features["path_depth"] = len([p for p in parsed.path.split("/") if p])
        features["has_query"] = 1 if parsed.query else 0
        features["has_fragment"] = 1 if parsed.fragment else 0

        features["has_ip"] = 1 if re.match(r"^\d+\.\d+\.\d+\.\d+$", host) else 0
        features["has_suspicious_tld"] = (
            1 if any(host.endswith(tld) for tld in _SUSPICIOUS_TLDS) else 0
        )
        features["is_free_hosting"] = (
            1
            if any(host == s or host.endswith(f".{s}") for s in _FREE_HOSTING_SUFFIXES)
            else 0
        )

        features["url_entropy"] = _calculate_entropy(norm_url)
        features["domain_entropy"] = _calculate_entropy(host)
        features["path_entropy"] = _calculate_entropy(parsed.path)

        n = len(norm_url)
        features["digit_ratio"] = sum(c.isdigit() for c in norm_url) / n if n else 0.0
        features["letter_ratio"] = sum(c.isalpha() for c in norm_url) / n if n else 0.0
        features["special_char_ratio"] = (
            sum(not c.isalnum() for c in norm_url) / n if n else 0.0
        )
    except Exception:
        features.update(
            {
                "url_length": 0, "domain_length": 0, "path_length": 0, "query_length": 0,
                "num_dots": 0, "num_hyphens": 0, "num_underscores": 0, "num_slashes": 0,
                "num_question_marks": 0, "num_equals": 0, "num_ampersands": 0,
                "uses_https": 0, "uses_http": 0, "has_port": 0, "port_number": 0,
                "has_path": 0, "path_depth": 0, "has_query": 0, "has_fragment": 0,
                "has_ip": 0, "has_suspicious_tld": 0, "is_free_hosting": 0,
                "url_entropy": 0.0, "domain_entropy": 0.0, "path_entropy": 0.0,
                "digit_ratio": 0.0, "letter_ratio": 0.0, "special_char_ratio": 0.0,
            }
        )
    return features


def _extract_domain_features(domain: str) -> Dict[str, Any]:
    """Extract domain-based features using tldextract (accurate for .co.th / .th)."""
    features: Dict[str, Any] = {}
    try:
        clean_dom = (domain or "").strip().lower()
        ext = tldextract.extract(clean_dom)
        domain_name = (ext.domain or "").lower()
        tld = (ext.suffix or "").lower()
        sub = (ext.subdomain or "").lower()
        if sub == "www":
            sub = ""
        elif sub.startswith("www."):
            sub = sub[4:]
        sub_parts = [p for p in sub.split(".") if p] if sub else []

        features["domain_length"] = len(clean_dom)
        features["subdomain_count"] = len(sub_parts)
        features["has_subdomain"] = 1 if sub_parts else 0

        features["tld_length"] = len(tld)
        features["is_common_tld"] = 1 if tld in _COMMON_TLDS else 0

        features["domain_name_length"] = len(domain_name)
        features["domain_name_entropy"] = _calculate_entropy(domain_name)

        features["has_numbers"] = 1 if any(c.isdigit() for c in domain_name) else 0
        features["has_hyphens"] = 1 if "-" in domain_name else 0
        features["has_underscores"] = 1 if "_" in domain_name else 0
        features["has_homoglyph"] = 1 if has_homoglyphs(clean_dom) else 0

        features["suspicious_keywords"] = _count_suspicious_keywords(
            f"{sub}.{domain_name}" if sub else domain_name
        )
    except Exception:
        features.update(
            {
                "domain_length": 0, "subdomain_count": 0, "has_subdomain": 0,
                "tld_length": 0, "is_common_tld": 0, "domain_name_length": 0,
                "domain_name_entropy": 0.0, "has_numbers": 0, "has_hyphens": 0,
                "has_underscores": 0, "has_homoglyph": 0, "suspicious_keywords": 0,
            }
        )
    return features


def _extract_html_features(html_content: str) -> Dict[str, Any]:
    """Extract accurate HTML & Thai-phishing content features."""
    features: Dict[str, Any] = {}
    try:
        html_lower = html_content.lower()
        visible_text = strip_html(html_content)
        title_text = extract_title(html_content)

        features["html_length"] = len(html_content)
        features["title_length"] = len(title_text)

        features["form_count"] = len(re.findall(r"<form\b", html_lower))
        features["input_count"] = len(re.findall(r"<input\b", html_lower))
        features["password_inputs"] = len(
            re.findall(r'<input\b[^>]*type=["\']?password["\']?', html_lower)
        )
        features["hidden_inputs"] = len(
            re.findall(r'<input\b[^>]*type=["\']?hidden["\']?', html_lower)
        )
        features["thai_credential_inputs"] = len(
            _THAI_CREDENTIAL_INPUT_RE.findall(html_content)
        )

        all_scripts = re.findall(r"<script\b[^>]*>", html_lower)
        ext_scripts = sum(1 for s in all_scripts if re.search(r"\bsrc\s*=", s))
        features["script_count"] = len(all_scripts)
        features["external_scripts"] = ext_scripts
        features["inline_scripts"] = max(0, len(all_scripts) - ext_scripts)

        features["link_count"] = len(re.findall(r"<a\b", html_lower))
        features["external_links"] = len(re.findall(r'href=["\']https?://', html_lower))
        features["internal_links"] = len(re.findall(r'href=["\'][/#]', html_lower))

        features["image_count"] = len(re.findall(r"<img\b", html_lower))
        features["external_images"] = len(
            re.findall(r'<img\b[^>]*src=["\']https?://', html_lower)
        )

        features["meta_count"] = len(re.findall(r"<meta\b", html_lower))
        features["has_description"] = 1 if 'name="description"' in html_lower else 0
        features["has_keywords"] = 1 if 'name="keywords"' in html_lower else 0

        features["suspicious_js_functions"] = _count_suspicious_js_functions(html_content)
        features["suspicious_attributes"] = _count_suspicious_attributes(html_content)
        features["has_exfil_endpoint"] = 1 if _EXFIL_RE.search(html_content) else 0
        features["phishing_keyword_hits"] = len(KEYWORD_RE.findall(visible_text))

        features["text_to_html_ratio"] = (
            len(visible_text) / len(html_content) if html_content else 0.0
        )
    except Exception:
        features.update(
            {
                "html_length": 0, "title_length": 0, "form_count": 0, "input_count": 0,
                "password_inputs": 0, "hidden_inputs": 0, "thai_credential_inputs": 0,
                "script_count": 0, "external_scripts": 0, "inline_scripts": 0,
                "link_count": 0, "external_links": 0, "internal_links": 0,
                "image_count": 0, "external_images": 0, "meta_count": 0,
                "has_description": 0, "has_keywords": 0, "suspicious_js_functions": 0,
                "suspicious_attributes": 0, "has_exfil_endpoint": 0,
                "phishing_keyword_hits": 0, "text_to_html_ratio": 0.0,
            }
        )
    return features


def _calculate_entropy(text: str) -> float:
    if not text:
        return 0.0
    char_counts: Dict[str, int] = {}
    for char in text:
        char_counts[char] = char_counts.get(char, 0) + 1
    entropy = 0.0
    text_len = len(text)
    for count in char_counts.values():
        p = count / text_len
        if p > 0:
            entropy -= p * math.log2(p)
    return entropy


def _count_suspicious_keywords(text: str) -> int:
    suspicious_keywords = [
        "login", "signin", "sign-in", "log-in", "secure", "verify", "verification",
        "account", "portal", "support", "update", "reset", "password", "wallet",
        "payment", "pay", "billing", "auth", "confirm", "validate", "suspended",
        "blocked", "locked", "urgent", "kyc", "otp", "claim", "refund", "official",
    ]
    text_lower = (text or "").lower()
    return sum(1 for kw in suspicious_keywords if kw in text_lower)


def _count_suspicious_js_functions(html_content: str) -> int:
    """Count high-confidence obfuscation/evasion JS patterns (not normal setTimeout/innerHTML)."""
    return len(_STRONG_OBFUSCATION_RE.findall(html_content or ""))


def _count_suspicious_attributes(html_content: str) -> int:
    """Count inline JS event handlers that call eval/atob/location redirects."""
    return len(
        re.findall(
            r'on(?:load|error|submit|click)\s*=\s*["\'][^"\']*(?:eval|atob|location|document\.write)',
            html_content or "",
            re.IGNORECASE,
        )
    )


def calculate_ml_score(features: Dict[str, Any]) -> Tuple[float, str]:
    """Calculate calibrated feature-based phishing score in [0.0, 1.0]."""
    score = 0.0

    # URL / Domain signals
    if features.get("url_length", 0) > 100:
        score += 0.08
    if features.get("url_entropy", 0.0) > 4.2:
        score += 0.10
    if features.get("has_ip", 0):
        score += 0.20
    if features.get("has_suspicious_tld", 0):
        score += 0.15
    if features.get("is_free_hosting", 0):
        score += 0.12
    if features.get("has_homoglyph", 0):
        score += 0.20
    if features.get("subdomain_count", 0) >= 3:
        score += 0.10
    if features.get("has_numbers", 0) and features.get("has_hyphens", 0):
        score += 0.08
    if features.get("suspicious_keywords", 0) >= 2:
        score += 0.12
    if not features.get("is_common_tld", 1):
        score += 0.05

    # HTML / Thai-phishing content signals
    has_cred_form = (
        features.get("password_inputs", 0) > 0
        or (features.get("form_count", 0) > 0 and features.get("thai_credential_inputs", 0) >= 2)
    )
    if has_cred_form:
        score += 0.15
    if features.get("phishing_keyword_hits", 0) >= 3:
        score += 0.12
    if has_cred_form and features.get("phishing_keyword_hits", 0) >= 3:
        # ฟอร์มกรอกรหัส + คำฟิชชิ่งไทย/อังกฤษครบคู่ = สัญญาณแรง
        score += 0.15
    if features.get("suspicious_js_functions", 0) >= 2:
        score += 0.15
    if features.get("has_exfil_endpoint", 0):
        score += 0.30
    if features.get("suspicious_attributes", 0) > 0:
        score += 0.10

    score = round(min(score, 1.0), 4)

    if score >= 0.7:
        label = "High Risk"
    elif score >= 0.4:
        label = "Medium Risk"
    else:
        label = "Low Risk"

    return score, label


def enhanced_phishing_detection(
    url: str, domain: str, html_content: str = None
) -> Dict[str, Any]:
    """Enhanced phishing detection using calibrated ML features."""
    features = extract_advanced_features(url, domain, html_content)
    ml_score, ml_label = calculate_ml_score(features)

    risk_flags = (
        "has_ip",
        "has_suspicious_tld",
        "is_free_hosting",
        "has_homoglyph",
        "has_exfil_endpoint",
        "suspicious_keywords",
        "suspicious_js_functions",
        "suspicious_attributes",
        "password_inputs",
    )
    high_risk_features = [
        k for k in risk_flags if isinstance(features.get(k), (int, float)) and features[k] > 0
    ]
    if features.get("phishing_keyword_hits", 0) >= 3:
        high_risk_features.append("phishing_keyword_hits")

    return {
        "features": features,
        "ml_score": ml_score,
        "ml_label": ml_label,
        "feature_count": len(features),
        "high_risk_features": high_risk_features,
    }