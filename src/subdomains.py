from typing import List, Set

from .utils.http import fetch_json


def find_subdomains(domain: str) -> List[str]:
    """Query crt.sh for subdomains of a registered domain.

    Returns up to 30 subdomains (unique, no wildcards).
    """
    # Quick guard: crt.sh is for domain names, not IPs
    try:
        import ipaddress

        ipaddress.ip_address(domain)
        return []
    except Exception:
        pass

    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    data, status, err = fetch_json(url, timeout=15, max_bytes=2 * 1024 * 1024, retries=1)
    if err or not isinstance(data, list):
        return []

    subs: Set[str] = set()
    for entry in data:
        name_val = entry.get("name_value") or ""
        for host in str(name_val).split("\n"):
            h = host.strip().lower()
            if not h or h == domain:
                continue
            if h.startswith("*."):
                h = h[2:]
            if h and h != domain:
                subs.add(h)

    # Return up to 30
    return sorted(list(subs))[:30]

