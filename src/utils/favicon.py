"""Favicon hashing for brand-clone detection.

Phishing clones frequently copy the target brand's favicon verbatim. Hashing
the favicon the same way Shodan/urlscan do (base64 of the raw bytes, then
MurmurHash3 32-bit signed) lets us flag a candidate whose favicon is byte-for-
byte identical to the official site's.

Match is exact only: mmh3 of identical bytes is identical; a one-byte change
produces a completely different hash. That is the point — an exact match means
the file was copied, not merely similar.
"""

import base64
import re
from typing import Optional
from urllib.parse import urljoin, urlparse

import requests
import mmh3


_ICON_LINK_RE = re.compile(
    r'<link[^>]+rel=["\'][^"\']*icon[^"\']*["\'][^>]*>', re.IGNORECASE
)
_HREF_RE = re.compile(r'href=["\']([^"\']+)["\']', re.IGNORECASE)

_HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; PhishScan/1.2)"}


def _favicon_url(page_url: str, html: str = "") -> str:
    """Resolve the favicon URL from a page's <link rel="icon">, else /favicon.ico."""
    if html:
        m = _ICON_LINK_RE.search(html)
        if m:
            href = _HREF_RE.search(m.group(0))
            if href:
                return urljoin(page_url, href.group(1))
    parsed = urlparse(page_url)
    return f"{parsed.scheme or 'https'}://{parsed.netloc}/favicon.ico"


def get_favicon_hash(url: str, html: str = "", timeout: float = 5.0) -> Optional[int]:
    """Fetch a site's favicon and return its mmh3 hash (Shodan-style).

    Returns None on any failure (no favicon, network error, empty body) — never
    raises.
    """
    try:
        fav_url = _favicon_url(url, html)
        resp = requests.get(
            fav_url, timeout=timeout, allow_redirects=True, headers=_HEADERS
        )
        if resp.status_code != 200 or not resp.content:
            return None
        # Shodan-style: base64-encode the raw bytes (with newlines, as the
        # python-requests/standard tooling produces) then mmh3 hash the text.
        b64 = base64.encodebytes(resp.content)
        return mmh3.hash(b64)
    except Exception:
        return None
