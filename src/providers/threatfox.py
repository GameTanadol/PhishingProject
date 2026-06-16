from typing import Dict, Any

from ..utils.http import post_json


def check_threatfox_domain(domain: str, api_key: str = "") -> Dict[str, Any]:
    """Check domain against ThreatFox (abuse.ch) IOC database.

    API: POST https://threatfox-api.abuse.ch/api/v1/
    Auth-Key header is optional but recommended (free at https://auth.abuse.ch/).
    """
    result = {
        "name": "ThreatFox",
        "category": "provider",
        "hit": False,
        "weight": 0,
        "details": {},
    }
    try:
        headers = {"Auth-Key": api_key} if api_key else None
        body = {"query": "search_ioc", "search_term": domain}
        data, status, err = post_json(
            "https://threatfox-api.abuse.ch/api/v1/", body, headers=headers, timeout=15
        )
        if err:
            result["details"] = {"error": err, "status": status}
            return result
        if not isinstance(data, dict):
            result["details"] = {"error": "Invalid JSON", "status": status}
            return result

        if data.get("query_status") == "ok":
            iocs = data.get("data") or []
            if isinstance(iocs, list) and len(iocs) > 0:
                result["hit"] = True
                result["weight"] = 50
                first = iocs[0] if isinstance(iocs[0], dict) else {}
                result["details"] = {
                    "ioc_count": len(iocs),
                    "malware": first.get("malware_printable"),
                    "threat_type": first.get("threat_type"),
                }
            else:
                result["details"] = {"ioc_count": 0}
        else:
            result["details"] = {"query_status": data.get("query_status")}
    except Exception as e:
        result["details"] = {"error": str(e)}
    return result
