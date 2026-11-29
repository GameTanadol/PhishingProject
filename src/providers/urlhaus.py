from typing import Dict, Any, List, Set
from urllib.parse import urlparse

from ..utils.http import post_form

_URLHAUS_HOST_API = "https://urlhaus.abuse.ch/api/v1/host/"


def _clean_host(raw: str) -> str:
    text = (raw or "").strip().lower()
    if not text:
        return ""
    if "://" in text:
        host = urlparse(text).hostname or ""
    else:
        host = text.split("/", 1)[0].split(":", 1)[0]
    return host.strip(".")


def check_urlhaus_host(domain: str) -> Dict[str, Any]:
    """Check URLhaus (abuse.ch) for a host.

    Uses public API: POST https://urlhaus.abuse.ch/api/v1/host/
    - Active online malicious URL(s) or >= 5 URLs => +55
    - Historical offline malicious URL(s) => +30
    """
    result: Dict[str, Any] = {
        "name": "URLhaus",
        "category": "provider",
        "hit": False,
        "weight": 0,
        "details": {},
    }

    host = _clean_host(domain)
    if not host:
        result["details"] = {"error": "Empty domain"}
        return result

    try:
        data, status, err = post_form(
            _URLHAUS_HOST_API, {"host": host}, timeout=15
        )
        if status == 401:
            result["details"] = {
                "error": "Auth-Key required by abuse.ch (HTTP 401)",
                "status": status,
            }
            return result
        if err:
            result["details"] = {"error": err, "status": status}
            return result
        if not isinstance(data, dict):
            result["details"] = {"error": "Invalid JSON", "status": status}
            return result

        query_status = data.get("query_status")
        if query_status == "ok":
            urls = data.get("urls") or data.get("malicious_urls") or []
            if not isinstance(urls, list):
                urls = []

            online_count = 0
            offline_count = 0
            threats: Set[str] = set()
            tags: Set[str] = set()
            sample_urls: List[str] = []

            for item in urls:
                if not isinstance(item, dict):
                    continue
                u_status = str(item.get("url_status") or "").lower()
                if u_status == "online":
                    online_count += 1
                else:
                    offline_count += 1

                threat = str(item.get("threat") or "").strip()
                if threat:
                    threats.add(threat)

                raw_tags = item.get("tags")
                if isinstance(raw_tags, list):
                    tags.update(str(t).strip().lower() for t in raw_tags if t)

                u_str = str(item.get("url") or "").strip()
                if u_str and u_str not in sample_urls and len(sample_urls) < 5:
                    sample_urls.append(u_str)

            blacklists = (
                data.get("blacklists") if isinstance(data.get("blacklists"), dict) else {}
            )

            result["details"] = {
                "count": len(urls),
                "online_count": online_count,
                "offline_count": offline_count,
                "threats": sorted(threats),
                "tags": sorted(tags)[:10],
                "blacklists": blacklists,
                "sample_urls": sample_urls,
            }

            if len(urls) > 0:
                result["hit"] = True
                if online_count > 0 or len(urls) >= 5:
                    result["weight"] = 55
                else:
                    # เคยมีประวัติแต่ offline หมดแล้ว ให้น้ำหนักปานกลางกัน false positive กับเว็บที่แก้แล้ว
                    result["weight"] = 30
        else:
            result["details"] = {"query_status": query_status}
    except Exception as e:
        result["details"] = {"error": str(e)}

    return result