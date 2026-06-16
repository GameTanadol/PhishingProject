from typing import Dict, Any, List

from ..utils.http import fetch_json, post_json


def search_urlscan_domain(domain: str, api_key: str = "") -> Dict[str, Any]:
    """Search urlscan.io for observations on a domain.

    Returns a summary with recent hits count and list of unique page URLs.
    """
    result = {
        "name": "urlscan.io search",
        "category": "provider",
        "hit": False,
        "details": {},
    }
    headers = {"Accept": "application/json"}
    if api_key:
        headers["API-Key"] = api_key
    q = f"domain:{domain}"
    data, status, err = fetch_json(
        f"https://urlscan.io/api/v1/search/?q={q}", headers=headers, timeout=15
    )
    if err or not isinstance(data, dict):
        result["details"] = {"error": err or f"HTTP {status}"}
        return result
    total = int(data.get("total", 0) or 0)
    # Consider any result as a soft signal but not a reputation hit
    result["hit"] = total > 0
    urls: List[str] = []
    for entry in data.get("results", [])[:10]:
        try:
            page = entry.get("page", {})
            url = page.get("url")
            if url:
                urls.append(url)
        except Exception:
            continue
    result["details"] = {"total": total, "sample_urls": urls}
    return result


def submit_to_urlscan(url: str, api_key: str) -> Dict[str, Any]:
    """Submit a URL to urlscan.io (optional).

    Requires API key; returns scan ID if accepted.
    """
    result = {
        "name": "urlscan.io submit",
        "category": "provider",
        "hit": False,
        "details": {},
    }
    if not api_key:
        result["details"] = {"error": "missing API key"}
        return result
    headers = {"API-Key": api_key}
    body = {"url": url, "visibility": "public"}
    data, status, err = post_json("https://urlscan.io/api/v1/scan/", body, headers=headers, timeout=15)
    if err or not isinstance(data, dict):
        result["details"] = {"error": err or f"HTTP {status}"}
        return result
    uuid = data.get("uuid")
    result["hit"] = bool(uuid)
    result["details"] = {"uuid": uuid}
    return result

