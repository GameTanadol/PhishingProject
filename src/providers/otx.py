from typing import Dict, Any

from ..utils.http import fetch_json


def check_otx_domain(domain: str, api_key: str) -> Dict[str, Any]:
    """Check AlienVault OTX domain general info.

    Considers pulse_info.count > 0 as a weak positive (+15).
    """
    result = {
        "name": "OTX",
        "category": "provider",
        "hit": False,
        "weight": 0,
        "details": {},
    }
    headers = {}
    if api_key:
        headers["X-OTX-API-KEY"] = api_key

    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/general"
    data, status, err = fetch_json(url, headers=headers, timeout=15)
    if err or not isinstance(data, dict):
        result["details"] = {"error": err or f"HTTP {status}"}
        return result

    pulse_info = data.get("pulse_info") or {}
    count = int(pulse_info.get("count", 0) or 0)
    result["details"] = {"pulses": count}
    if count > 0:
        result["hit"] = True
        result["weight"] = 15
    return result

