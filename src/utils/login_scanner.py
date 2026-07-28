"""Login-path scanner.

Probes a candidate site for credential-harvesting pages by requesting a set
of common login/auth paths and checking whether any returns a page with a
password input. A live login form on a suspicious clone is a strong
credential-phishing signal.

Two-layer filtering:
  1. Caller only invokes this after the domain is confirmed live (DNS + HTTP).
  2. Each path here must return HTTP 200 and stay on the same registrable
     domain before its HTML is parsed for a password field.
"""

import requests
from bs4 import BeautifulSoup
from urllib.parse import urlparse
import tldextract

from .text import strip_html


LOGIN_PATHS = [
    # Root — many phishing pages put the credential form directly on the
    # landing page instead of a dedicated login path.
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
    # Banking/Finance
    "/banking", "/online-banking",
    "/netbanking", "/ibanking",
    "/transfer", "/transaction",
    "/verify", "/verification",
    "/confirm", "/confirmation",
    # Social/Email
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


def _looks_like_js_app_shell(html: str) -> bool:
    """Thin body + heavy script tags — likely a JS-rendered (SPA) page whose
    real form only appears after the client-side app mounts."""
    if not html:
        return True
    script_count = html.lower().count("<script")
    body_text_len = len(strip_html(html))
    return script_count >= 3 and body_text_len < 500


def _browser_check_password_field(url: str, timeout_ms: int = 12000) -> bool:
    """Render the page in headless Chromium and check for a rendered
    password input. Fallback for SPA login forms that static requests can't
    see (React/Vue apps that inject the form after mount). Only called for
    the root path when static parsing looks like an empty app shell — too
    slow to run on every one of the ~60 probed paths.
    """
    try:
        from playwright.sync_api import sync_playwright
    except Exception:
        return False
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            try:
                page = browser.new_page(
                    user_agent="Mozilla/5.0 (compatible; PhishScan/1.2)"
                )
                page.goto(url, timeout=timeout_ms, wait_until="load")
                page.wait_for_timeout(2000)
                found = page.locator('input[type="password"]').count() > 0
            finally:
                browser.close()
        return bool(found)
    except Exception:
        return False


def scan_login_paths(url: str, timeout: float = 5.0) -> dict:
    """Scan common login paths for a credential-harvesting form.

    Returns a dict (never raises):
        {
          "found": bool,            # any path had a password field
          "paths_hit": list[str],   # which paths had one
          "urls_hit": list[str],    # full URLs of pages with a password field
          "total_scanned": int,     # paths that returned a usable response
        }
    """
    result = {"found": False, "paths_hit": [], "urls_hit": [], "total_scanned": 0}

    try:
        ext = tldextract.extract(url)
        base_domain = (ext.top_domain_under_public_suffix or "").lower()
        if not base_domain:
            return result
        base_url = f"https://{base_domain}"
    except Exception:
        return result

    headers = {"User-Agent": "Mozilla/5.0 (compatible; PhishScan/1.2)"}

    for path in LOGIN_PATHS:
        try:
            resp = requests.get(
                base_url + path,
                timeout=timeout,
                allow_redirects=True,
                headers=headers,
            )
        except Exception:
            continue

        # Layer-2 filter: only parse pages that actually exist and stayed on
        # the same registrable domain (a redirect off to e.g. accounts.google.com
        # is the legitimate brand, not a phishing form).
        if resp.status_code != 200:
            continue
        final_host = (urlparse(resp.url).hostname or "").lower()
        if base_domain not in final_host:
            continue

        result["total_scanned"] += 1

        try:
            soup = BeautifulSoup(resp.text, "lxml")
            pwd_inputs = soup.find_all("input", {"type": "password"})
        except Exception:
            continue

        if pwd_inputs:
            result["found"] = True
            result["paths_hit"].append(path)
            result["urls_hit"].append(resp.url)
        elif path == "/" and _looks_like_js_app_shell(resp.text):
            # Root path only: static HTML looks like an empty SPA shell —
            # worth a real browser render to catch client-side-injected
            # login forms that requests/BeautifulSoup can't see.
            if _browser_check_password_field(resp.url):
                result["found"] = True
                result["paths_hit"].append("/ (rendered)")
                result["urls_hit"].append(resp.url)

    return result
