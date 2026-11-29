"""Login-path scanner.

Probes a candidate site for credential-harvesting pages by requesting a set
of common login/auth paths (including Thai banking/e-wallet phishing paths)
and checking whether any returns a page with a password input or Thai/banking
credential-harvesting fields (PIN, OTP, citizen ID, card/account number).

Two-layer filtering:
1. Caller only invokes this after the domain is confirmed live (DNS + HTTP).
2. Each path here must return HTTP 200 and stay on the same registrable
   domain before its HTML is parsed for credential fields.
"""

from concurrent.futures import ThreadPoolExecutor, as_completed
import re
from typing import Dict, Any, List, Tuple
from urllib.parse import urlparse

import requests
import tldextract
from bs4 import BeautifulSoup

from .http import DEFAULT_HEADERS, DEFAULT_UA
from .text import strip_html


LOGIN_PATHS = [
    # Root — many phishing pages put the credential form directly on the landing page.
    "/",
    # Common
    "/login", "/signin", "/sign-in", "/log-in",
    "/account", "/accounts",
    "/auth", "/authenticate", "/authentication",
    "/user/login", "/users/sign_in",
    "/wp-login.php", "/wp-admin",
    "/admin", "/administrator",
    "/portal", "/dashboard",
    "/secure", "/security",
    "/member", "/members/login",
    "/customer/account/login",
    "/myaccount", "/my-account",
    "/panel", "/cpanel",
    "/webmail", "/mail",
    "/oa/login", "/sso/login",
    # Banking / Finance / Thai phishing kits
    "/banking", "/online-banking",
    "/netbanking", "/ibanking", "/ebanking", "/mbanking", "/ib",
    "/transfer", "/transaction",
    "/verify", "/verification", "/verify-account",
    "/confirm", "/confirmation", "/confirm-identity",
    "/otp", "/pin", "/kyc",
    "/th", "/th/login", "/th/signin", "/th/verify",
    "/kplus", "/line-login",
    # Social / Email
    "/login.php", "/signin.php",
    "/index.php?action=login",
    "/connect", "/oauth",
    "/sso", "/saml",
    # eCommerce
    "/checkout", "/cart/login",
    "/customer/login",
    "/shop/my-account",
    # Hosting panels
    "/plesk", "/directadmin",
    # Generic kit paths
    "/page", "/pages/login",
    "/home/login",
    "/support/login",
    "/update", "/updates",
    "/reset", "/password-reset",
    "/recover", "/recovery",
    "/secure/login", "/safe/login",
    "/login/index.php",
]

# สัญญาณช่องกรอกข้อมูลลับที่เว็บฟิชชิ่งไทยและสากลนิยมใช้แทน/ร่วมกับ input[type=password]
_SENSITIVE_FIELD_RE = re.compile(
    r"(?:pass(?:word|wd|code)?|รหัสผ่าน|รหัส\s*pin|pin\s*code|\bpin\b|"
    r"\botp\b|รหัส\s*otp|รหัสยืนยัน|one[-_]?time|"
    r"เลขบัตรประชาชน|บัตรประชาชน|citizen[_-]?id|national[_-]?id|id[_-]?card|"
    r"เลขบัญชี|เลขหน้าบัตร|หมายเลขบัตร|card[_-]?num|cc-number|\bcvv\b|\bcvc\b)",
    re.IGNORECASE,
)

_SENSITIVE_AUTOCOMPLETE = {
    "current-password",
    "new-password",
    "one-time-code",
    "cc-number",
    "cc-csc",
}


def _ensure_scheme(url: str) -> str:
    u = (url or "").strip()
    if u and not u.startswith(("http://", "https://")):
        return f"https://{u}"
    return u


def _same_registrable_domain(host: str, base_domain: str) -> bool:
    h = (host or "").lower().strip(".")
    b = (base_domain or "").lower().strip(".")
    return bool(h and b and (h == b or h.endswith(f".{b}")))


def _looks_like_js_app_shell(html: str) -> bool:
    """Thin body + heavy script tags — likely a JS-rendered (SPA) page."""
    if not html:
        return True
    script_count = html.lower().count("<script")
    body_text_len = len(strip_html(html))
    return script_count >= 3 and body_text_len < 500


def _detect_credential_fields(soup: BeautifulSoup) -> List[str]:
    """Return list of credential-harvesting signals found in parsed HTML."""
    signals: List[str] = []

    if soup.find("input", {"type": re.compile(r"^password$", re.I)}):
        signals.append("password_input")

    # ตรวจ input ที่ไม่ได้ตั้ง type="password" แต่หลอกเก็บ PIN / OTP / รหัสผ่าน / บัตรประชาชน / บัตรเครดิต
    for inp in soup.find_all("input"):
        inp_type = str(inp.get("type") or "text").lower()
        if inp_type in ("hidden", "submit", "button", "checkbox", "radio", "image", "reset", "file"):
            continue
        autocomplete = str(inp.get("autocomplete") or "").lower().strip()
        if autocomplete in _SENSITIVE_AUTOCOMPLETE:
            if "sensitive_autocomplete" not in signals:
                signals.append("sensitive_autocomplete")
            continue

        attr_blob = " ".join(
            str(inp.get(k) or "")
            for k in ("name", "id", "placeholder", "aria-label", "title")
        )
        if attr_blob and _SENSITIVE_FIELD_RE.search(attr_blob):
            if "thai_or_banking_credential_input" not in signals:
                signals.append("thai_or_banking_credential_input")

    return signals


def _browser_check_credential_fields(url: str, timeout_ms: int = 12000) -> List[str]:
    """Render SPA page in headless Chromium and check for password or Thai credential inputs."""
    try:
        from playwright.sync_api import sync_playwright
    except Exception:
        return []
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            try:
                context = browser.new_context(
                    user_agent=DEFAULT_UA,
                    locale="th-TH",
                )
                page = context.new_page()
                page.goto(url, timeout=timeout_ms, wait_until="load")
                page.wait_for_timeout(2000)

                signals: List[str] = []
                if page.locator('input[type="password"]').count() > 0:
                    signals.append("password_input_rendered")
                else:
                    html = page.content()
                    if html:
                        soup = BeautifulSoup(html, "lxml")
                        for sig in _detect_credential_fields(soup):
                            signals.append(f"{sig}_rendered")
                return signals
            finally:
                browser.close()
    except Exception:
        return []


def _probe_single_path(
    sess: requests.Session,
    base_url: str,
    base_domain: str,
    path: str,
    timeout: float,
) -> Tuple[str, bool, str, List[str]]:
    """Probe one path. Returns (path, scanned_ok, final_url, signals)."""
    try:
        resp = sess.get(
            base_url + path,
            timeout=timeout,
            allow_redirects=True,
        )
    except Exception:
        return path, False, "", []

    if resp.status_code != 200:
        return path, False, "", []

    final_host = (urlparse(resp.url).hostname or "").lower()
    if not _same_registrable_domain(final_host, base_domain):
        return path, False, "", []

    # กันหน้า binary/JSON ไม่ให้เสียเวลา parse HTML
    ct = (resp.headers.get("Content-Type") or "").lower()
    if ct and "html" not in ct and "xml" not in ct and "text/plain" not in ct:
        return path, True, resp.url, []

    try:
        # ใช้ UTF-8 fallback กันภาษาไทยเพี้ยนเวลา server ไม่ส่ง charset
        if resp.encoding and resp.encoding.lower() == "iso-8859-1" and "charset" not in ct:
            resp.encoding = "utf-8"
        html = resp.text
        soup = BeautifulSoup(html, "lxml")
        signals = _detect_credential_fields(soup)
    except Exception:
        return path, True, resp.url, []

    if not signals and path == "/" and _looks_like_js_app_shell(html):
        signals = _browser_check_credential_fields(resp.url)

    return path, True, resp.url, signals


def scan_login_paths(url: str, timeout: float = 5.0) -> Dict[str, Any]:
    """Scan common login paths for a credential-harvesting form.

    Returns a dict (never raises):
        {
          "found": bool,                # any path had a credential/password field
          "paths_hit": list[str],       # which paths had one
          "urls_hit": list[str],        # full URLs of pages with a credential field
          "total_scanned": int,         # paths that returned a usable response
          "credential_signals": list[str],
        }
    """
    result: Dict[str, Any] = {
        "found": False,
        "paths_hit": [],
        "urls_hit": [],
        "total_scanned": 0,
        "credential_signals": [],
    }

    try:
        normalized = _ensure_scheme(url)
        parsed = urlparse(normalized)
        host = (parsed.netloc or "").strip()
        ext = tldextract.extract(normalized)
        base_domain = (
            getattr(ext, "top_domain_under_public_suffix", "")
            or getattr(ext, "registered_domain", "")
            or ""
        ).lower()
        if not host or not base_domain:
            return result
        # คง scheme + subdomain เดิมไว้ ไม่ตัด subdomain ทิ้ง
        base_url = f"{parsed.scheme or 'https'}://{host}"
    except Exception:
        return result

    all_signals = set()

    with requests.Session() as sess:
        sess.headers.update(DEFAULT_HEADERS)

        # 1. เช็คหน้า root ("/") ก่อน ถ้าเจอแล้วก็ยังเก็บข้อมูลครบและเร็ว
        path, scanned, final_url, signals = _probe_single_path(
            sess, base_url, base_domain, "/", timeout
        )
        if scanned:
            result["total_scanned"] += 1
        if signals:
            result["found"] = True
            label = "/ (rendered)" if any(s.endswith("_rendered") for s in signals) else "/"
            result["paths_hit"].append(label)
            result["urls_hit"].append(final_url)
            all_signals.update(signals)

        # 2. ยิง path ที่เหลือแบบขนาน (8 threads) และหยุดเมื่อเจอครบ 3 จุดเพื่อประหยัดเวลา
        remaining_paths = [p for p in LOGIN_PATHS if p != "/"]
        with ThreadPoolExecutor(max_workers=8) as executor:
            futures = {
                executor.submit(
                    _probe_single_path, sess, base_url, base_domain, p, timeout
                ): p
                for p in remaining_paths
            }
            for fut in as_completed(futures):
                try:
                    p, p_scanned, p_url, p_signals = fut.result()
                except Exception:
                    continue
                if p_scanned:
                    result["total_scanned"] += 1
                if p_signals:
                    result["found"] = True
                    result["paths_hit"].append(p)
                    if p_url and p_url not in result["urls_hit"]:
                        result["urls_hit"].append(p_url)
                    all_signals.update(p_signals)
                    if len(result["paths_hit"]) >= 3:
                        for pending in futures:
                            pending.cancel()
                        break

    result["credential_signals"] = sorted(all_signals)
    return result