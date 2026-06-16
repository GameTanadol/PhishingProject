from typing import Dict, Any

from ..utils.http import post_form


def check_phishtank_url(url: str, api_key: str = "") -> Dict[str, Any]:
    """Check URL against PhishTank (optional API key).

    API: https://checkurl.phishtank.com/checkurl/
    Requires 'app_key' for higher limits; without key may be rejected.
    """
    result = {
        "name": "PhishTank",
        "category": "provider",
        "hit": False,
        "weight": 0,
        "details": {},
    }
    try:
        data = {"url": url, "format": "json"}
        if api_key:
            data["app_key"] = api_key
        resp, status, err = post_form("https://checkurl.phishtank.com/checkurl/", data, timeout=15)
        if err:
            result["details"] = {"error": err, "status": status}
            return result
        if not isinstance(resp, dict):
            result["details"] = {"error": f"Invalid JSON", "status": status}
            return result
        verdict = (
            resp.get("results", {}).get("in_database") and resp.get("results", {}).get("valid")
        )
        if verdict:
            result["hit"] = True
            result["weight"] = 60
            result["details"] = {"in_database": True}
        else:
            result["details"] = {"in_database": False}
    except Exception as e:
        result["details"] = {"error": str(e)}
    return result

