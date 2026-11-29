from typing import Dict, Any, List
from urllib.parse import urlparse

from ..utils.http import post_json


def _ensure_scheme(url: str) -> str:
    u = (url or "").strip()
    if u and not u.startswith(("http://", "https://")):
        return f"https://{u}"
    return u


def is_valid_url(url: str) -> bool:
    """Check if the URL is valid."""
    try:
        result = urlparse(_ensure_scheme(url))
        return all([result.scheme in ("http", "https"), result.netloc])
    except Exception:
        return False


def _build_url_variants(url: str) -> List[str]:
    """Generate http/https (and root) URL variants to check in a single API call."""
    normalized = _ensure_scheme(url)
    p = urlparse(normalized)
    host = (p.netloc or "").strip()
    if not host:
        return []

    path = p.path or "/"
    query = f"?{p.query}" if p.query else ""

    variants: List[str] = []
    for candidate in (
        f"https://{host}{path}{query}",
        f"http://{host}{path}{query}",
        f"https://{host}/",
        f"http://{host}/",
    ):
        if candidate not in variants:
            variants.append(candidate)
    return variants


def check_safe_browsing_v4(url: str, api_key: str = "") -> Dict[str, Any]:
    """Check Google Safe Browsing v4 for a URL (checks http/https variants in 1 call).

    - SOCIAL_ENGINEERING / MALWARE => +60
    - UNWANTED_SOFTWARE / POTENTIALLY_HARMFUL_APPLICATION => +40
    """
    result: Dict[str, Any] = {
        "name": "Google Safe Browsing",
        "category": "provider",
        "hit": False,
        "weight": 0,
        "details": {},
    }

    clean_key = (api_key or "").strip()
    if not clean_key:
        result["details"] = {"error": "Missing Safe Browsing API key"}
        return result

    if not is_valid_url(url):
        result["details"] = {"error": "Invalid URL format"}
        return result

    variants = _build_url_variants(url)
    if not variants:
        result["details"] = {"error": "Invalid URL format"}
        return result

    threat_types = [
        "MALWARE",
        "SOCIAL_ENGINEERING",
        "UNWANTED_SOFTWARE",
        "POTENTIALLY_HARMFUL_APPLICATION",
    ]

    body = {
        "client": {
            "clientId": "pd-cli",
            "clientVersion": "1.5.0",
        },
        "threatInfo": {
            "threatTypes": threat_types,
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": u} for u in variants],
        },
    }

    try:
        endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={clean_key}"
        data, status, err = post_json(endpoint, body, timeout=15)

        if err:
            result["details"] = {
                "error": err,
                "status": status,
                "message": "API request failed",
            }
            return result

        if status != 200:
            api_err = ""
            if isinstance(data, dict) and isinstance(data.get("error"), dict):
                api_err = str(data["error"].get("message") or "")
            result["details"] = {
                "error": api_err or f"HTTP {status}",
                "status": status,
                "message": "Unexpected API response",
            }
            return result

        if not isinstance(data, dict):
            result["details"] = {"error": "Invalid API response format", "status": status}
            return result

        matches = data.get("matches")
        if isinstance(matches, list) and matches:
            threats_info: Dict[str, Dict[str, Any]] = {}
            matched_urls: List[str] = []

            for match in matches:
                if not isinstance(match, dict):
                    continue
                threat_type = str(match.get("threatType") or "UNKNOWN")
                platform = str(match.get("platformType") or "UNKNOWN")
                matched_u = str((match.get("threat") or {}).get("url") or "")
                if matched_u and matched_u not in matched_urls:
                    matched_urls.append(matched_u)

                if threat_type not in threats_info:
                    threats_info[threat_type] = {"platforms": set(), "count": 0}
                threats_info[threat_type]["platforms"].add(platform)
                threats_info[threat_type]["count"] += 1

            formatted_threats = {
                t: {
                    "platforms": sorted(info["platforms"]),
                    "count": info["count"],
                }
                for t, info in threats_info.items()
            }

            threat_keys = sorted(threats_info.keys())
            result["hit"] = True
            if "SOCIAL_ENGINEERING" in threats_info or "MALWARE" in threats_info:
                result["weight"] = 60
            else:
                result["weight"] = 40

            result["details"] = {
                "threatTypes": threat_keys,
                "threatDetails": formatted_threats,
                "matchedUrls": matched_urls,
            }
    except Exception as e:
        result["details"] = {
            "error": str(e),
            "message": "Unexpected error during API request",
        }

    return result