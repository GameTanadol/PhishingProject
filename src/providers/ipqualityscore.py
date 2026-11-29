from typing import Dict, Any
from urllib.parse import quote, urlencode

from ..utils.http import fetch_json


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def check_ipqs_url(
    url: str,
    api_key: str = "",
    strictness: int = 0,
    scan_timeout: int = 5,
) -> Dict[str, Any]:
    """Check URL against IPQualityScore Malicious URL Scanner.

    API: https://www.ipqualityscore.com/api/json/url/{API_KEY}/{URL_ENCODED_URL}
    Requires a free API key (https://www.ipqualityscore.com/).
    """
    result: Dict[str, Any] = {
        "name": "IPQualityScore",
        "category": "provider",
        "hit": False,
        "weight": 0,
        "details": {},
    }
    if not api_key:
        result["details"] = {"error": "Missing IPQS API key"}
        return result

    target_url = (url or "").strip()
    if not target_url:
        result["details"] = {"error": "Empty URL"}
        return result
    if not target_url.startswith(("http://", "https://")):
        target_url = f"https://{target_url}"

    try:
        strictness_val = max(0, min(2, _safe_int(strictness, 0)))
        scan_timeout_val = max(1, min(10, _safe_int(scan_timeout, 5)))

        encoded_url = quote(target_url, safe="")
        query = urlencode({"strictness": strictness_val, "timeout": scan_timeout_val})
        endpoint = (
            f"https://www.ipqualityscore.com/api/json/url/"
            f"{api_key}/{encoded_url}?{query}"
        )

        data, status, err = fetch_json(endpoint, timeout=max(15, scan_timeout_val + 10))
        if err:
            result["details"] = {"error": err, "status": status}
            return result
        if not isinstance(data, dict):
            result["details"] = {"error": "Invalid JSON", "status": status}
            return result
        if not data.get("success", False):
            message = str(data.get("message", "request failed"))
            lower_msg = message.lower()
            result["details"] = {
                "error": message,
                "status": status,
                "quota_exceeded": any(
                    k in lower_msg for k in ("quota", "limit", "credit", "exceeded")
                ),
            }
            return result

        risk_score = _safe_int(data.get("risk_score"), 0)
        phishing = bool(data.get("phishing", False))
        malware = bool(data.get("malware", False))
        unsafe = bool(data.get("unsafe", False))
        suspicious = bool(data.get("suspicious", False))
        parking = bool(data.get("parking", False))
        spamming = bool(data.get("spamming", False))
        risky_tld = bool(data.get("risky_tld", False))
        hosted_content = bool(data.get("hosted_content", False))
        short_link_redirect = bool(data.get("short_link_redirect", False))
        domain_trust = str(data.get("domain_trust") or "not rated").lower()

        # Tiered weight to align with compute_score_v3 weighted provider scoring.
        # Avoid flagging parked domains unless explicitly confirmed as phishing/malware.
        if phishing or malware or risk_score >= 90 or domain_trust == "malicious":
            result["hit"] = True
            result["weight"] = 60
        elif not parking and (unsafe or risk_score >= 85):
            result["hit"] = True
            result["weight"] = 45
        elif not parking and (
            risk_score >= 75
            or (
                suspicious
                and (
                    risky_tld
                    or hosted_content
                    or short_link_redirect
                    or domain_trust == "suspicious"
                )
            )
        ):
            result["hit"] = True
            result["weight"] = 25

        result["details"] = {
            "risk_score": risk_score,
            "phishing": phishing,
            "malware": malware,
            "unsafe": unsafe,
            "suspicious": suspicious,
            "parking": parking,
            "spamming": spamming,
            "category": data.get("category"),
            "domain_trust": domain_trust,
            "domain_rank": _safe_int(data.get("domain_rank"), 0),
            "risky_tld": risky_tld,
            "hosted_content": hosted_content,
            "short_link_redirect": short_link_redirect,
            "language_code": data.get("language_code"),
            "status_code": _safe_int(data.get("status_code"), 0),
            "domain_age": data.get("domain_age"),
        }
    except Exception as e:
        result["details"] = {"error": str(e)}
    return result