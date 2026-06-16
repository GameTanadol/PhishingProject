from typing import Dict, Any
from urllib.parse import quote

from ..utils.http import fetch_json


def check_ipqs_url(url: str, api_key: str = "") -> Dict[str, Any]:
    """Check URL against IPQualityScore Malicious URL Scanner.

    API: https://www.ipqualityscore.com/api/json/url/{API_KEY}/{URL_ENCODED_URL}
    Requires a free API key (https://www.ipqualityscore.com/).
    """
    result = {
        "name": "IPQualityScore",
        "category": "provider",
        "hit": False,
        "weight": 0,
        "details": {},
    }
    if not api_key:
        result["details"] = {"error": "Missing IPQS API key"}
        return result
    try:
        encoded_url = quote(url, safe="")
        endpoint = f"https://www.ipqualityscore.com/api/json/url/{api_key}/{encoded_url}"
        data, status, err = fetch_json(endpoint, timeout=15)
        if err:
            result["details"] = {"error": err, "status": status}
            return result
        if not isinstance(data, dict):
            result["details"] = {"error": "Invalid JSON", "status": status}
            return result
        if not data.get("success", False):
            result["details"] = {"error": data.get("message", "request failed")}
            return result

        risk_score = data.get("risk_score", 0)
        phishing = bool(data.get("phishing", False))
        malware = bool(data.get("malware", False))
        unsafe = bool(data.get("unsafe", False))
        suspicious = bool(data.get("suspicious", False))

        if phishing or malware or unsafe or risk_score >= 75:
            result["hit"] = True
            result["weight"] = 60
        result["details"] = {
            "risk_score": risk_score,
            "phishing": phishing,
            "malware": malware,
            "unsafe": unsafe,
            "suspicious": suspicious,
            "domain_age": data.get("domain_age"),
        }
    except Exception as e:
        result["details"] = {"error": str(e)}
    return result
