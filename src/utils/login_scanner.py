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


LOGIN_PATHS = [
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


def scan_login_paths(url: str, timeout: float = 5.0) -> dict:
    """Scan common login paths for a credential-harvesting form.

    Returns a dict (never raises):
        {
          "found": bool,            # any path had a password field
          "paths_hit": list[str],   # which paths had one
          "total_scanned": int,     # paths that returned a usable response
        }
    """
    result = {"found": False, "paths_hit": [], "total_scanned": 0}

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

    return result
