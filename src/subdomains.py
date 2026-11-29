import ipaddress
import re
from typing import List, Set
from urllib.parse import quote, urlparse

from .utils.http import fetch_json

_PRIORITY_PREFIXES = (
    "login", "signin", "auth", "sso", "secure", "verify",
    "ebanking", "ibanking", "banking", "online", "portal",
    "account", "myaccount", "admin", "webmail", "mail", "app",
    "kplus", "pay", "wallet", "kyc", "th",
)

_VALID_HOST_RE = re.compile(r"^[a-z0-9.-]+$")


def _clean_domain(raw: str) -> str:
    text = (raw or "").strip().lower()
    if not text:
        return ""
    if "://" in text:
        host = urlparse(text).hostname or ""
    else:
        host = text.split("/", 1)[0].split(":", 1)[0]
    return host.strip(".")


def find_subdomains(domain: str, limit: int = 30) -> List[str]:
    """Query crt.sh for subdomains of a registered domain.

    Filters strictly to subdomains of `domain`, excludes wildcards/unrelated
    SAN entries, and prioritizes auth/login-related subdomains up to `limit`.
    """
    clean_dom = _clean_domain(domain)
    if not clean_dom:
        return []

    # crt.sh is for domain names, not IPs
    try:
        ipaddress.ip_address(clean_dom)
        return []
    except Exception:
        pass

    try:
        url = f"https://crt.sh/?q=%25.{quote(clean_dom, safe='.')}&output=json"
        data, status, err = fetch_json(
            url, timeout=20, max_bytes=5 * 1024 * 1024, retries=1
        )
        if err or not isinstance(data, list):
            return []

        suffix = f".{clean_dom}"
        subs: Set[str] = set()

        for entry in data:
            if not isinstance(entry, dict):
                continue
            name_val = entry.get("name_value") or ""
            for host in str(name_val).split("\n"):
                h = host.strip().lower().lstrip("*.").rstrip(".")
                if not h or h == clean_dom or not h.endswith(suffix):
                    continue
                if " " in h or not _VALID_HOST_RE.match(h):
                    continue
                subs.add(h)

        # ดัน subdomain กลุ่ม auth/login/banking ขึ้นก่อน แล้วค่อยเรียงตามตัวอักษร
        def _sort_key(sub: str):
            left = sub[: -len(suffix)]
            is_priority = any(
                left == p or left.startswith(f"{p}.") or left.startswith(f"{p}-")
                for p in _PRIORITY_PREFIXES
            )
            return (0 if is_priority else 1, sub)

        return sorted(subs, key=_sort_key)[:limit]
    except Exception:
        return []