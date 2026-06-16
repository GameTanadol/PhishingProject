from typing import Dict, Any

from ..utils.http import post_form


def check_urlhaus_host(domain: str) -> Dict[str, Any]:
    """Check URLhaus (abuse.ch) for a host.

    Uses public API: POST https://urlhaus.abuse.ch/api/v1/host/
    """
    result = {
        "name": "URLhaus",
        "category": "provider",
        "hit": False,
        "details": {},
    }
    try:
        data, status, err = post_form(
            "https://urlhaus.abuse.ch/api/v1/host/", {"host": domain}, timeout=15
        )
        if err:
            result["details"] = {"error": err, "status": status}
            return result
        if not isinstance(data, dict):
            result["details"] = {"error": f"Invalid JSON", "status": status}
            return result
        if data.get("query_status") == "ok":
            urls = data.get("urls") or data.get("malicious_urls") or []
            if isinstance(urls, list) and len(urls) > 0:
                result["hit"] = True
                result["details"] = {"count": len(urls)}
            else:
                result["details"] = {"count": 0}
        else:
            result["details"] = {"query_status": data.get("query_status")}
    except Exception as e:
        result["details"] = {"error": str(e)}
    return result

