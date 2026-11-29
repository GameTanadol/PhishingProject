from typing import Dict, Any, List, Set
from urllib.parse import urlparse

from ..utils.http import post_json

_THREATFOX_API_URL = "https://threatfox-api.abuse.ch/api/v1/"


def _clean_domain(raw: str) -> str:
    text = (raw or "").strip().lower()
    if not text:
        return ""
    if "://" in text:
        host = urlparse(text).hostname or ""
    else:
        host = text.split("/", 1)[0].split(":", 1)[0]
    host = host.strip(".")
    return host[4:] if host.startswith("www.") else host


def _extract_ioc_host(ioc_value: str, ioc_type: str) -> str:
    val = (ioc_value or "").strip().lower()
    if not val:
        return ""
    if ioc_type == "url" or "://" in val:
        host = urlparse(val if "://" in val else f"http://{val}").hostname or ""
    else:
        # กรณี domain หรือ host:port
        host = val.split("/", 1)[0].split(":", 1)[0]
    host = host.strip(".")
    return host[4:] if host.startswith("www.") else host


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def check_threatfox_domain(domain: str, api_key: str = "") -> Dict[str, Any]:
    """Check domain against ThreatFox (abuse.ch) IOC database.

    API: POST https://threatfox-api.abuse.ch/api/v1/
    Auth-Key header is recommended/required (free at https://auth.abuse.ch/).
    - Verified IOC with confidence >= 75 or >= 3 IOCs => +55
    - Verified IOC with confidence >= 50 => +45
    - Verified IOC with lower confidence => +30
    """
    result: Dict[str, Any] = {
        "name": "ThreatFox",
        "category": "provider",
        "hit": False,
        "weight": 0,
        "details": {},
    }

    target_dom = _clean_domain(domain)
    if not target_dom:
        result["details"] = {"error": "Empty domain"}
        return result

    try:
        clean_key = (api_key or "").strip()
        headers = {"Auth-Key": clean_key} if clean_key else None
        body = {"query": "search_ioc", "search_term": target_dom}

        data, status, err = post_json(
            _THREATFOX_API_URL, body, headers=headers, timeout=15
        )

        if status == 401:
            result["details"] = {
                "error": "Auth-Key required or invalid (get free key at https://auth.abuse.ch/)",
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
            raw_iocs = data.get("data") or []
            if not isinstance(raw_iocs, list):
                raw_iocs = []

            # กรองเฉพาะ IOC ที่ host ตรงกับโดเมนเป้าหมายจริง (กัน substring match พลาด)
            matched_iocs: List[Dict[str, Any]] = []
            for item in raw_iocs:
                if not isinstance(item, dict):
                    continue
                ioc_host = _extract_ioc_host(
                    str(item.get("ioc") or ""), str(item.get("ioc_type") or "")
                )
                if ioc_host == target_dom or ioc_host.endswith(f".{target_dom}"):
                    matched_iocs.append(item)

            if matched_iocs:
                max_conf = max(
                    _safe_int(i.get("confidence_level"), 50) for i in matched_iocs
                )
                first = matched_iocs[0]
                tags: Set[str] = set()
                sample_iocs: List[str] = []

                for i in matched_iocs:
                    ioc_str = str(i.get("ioc") or "").strip()
                    if ioc_str and ioc_str not in sample_iocs and len(sample_iocs) < 5:
                        sample_iocs.append(ioc_str)
                    raw_tags = i.get("tags")
                    if isinstance(raw_tags, list):
                        tags.update(str(t).strip().lower() for t in raw_tags if t)

                result["hit"] = True
                if max_conf >= 75 or len(matched_iocs) >= 3:
                    result["weight"] = 55
                elif max_conf >= 50:
                    result["weight"] = 45
                else:
                    result["weight"] = 30

                result["details"] = {
                    "ioc_count": len(matched_iocs),
                    "raw_ioc_count": len(raw_iocs),
                    "max_confidence": max_conf,
                    "malware": first.get("malware_printable"),
                    "threat_type": first.get("threat_type"),
                    "first_seen": first.get("first_seen"),
                    "tags": sorted(tags)[:10],
                    "sample_iocs": sample_iocs,
                }
            else:
                result["details"] = {
                    "ioc_count": 0,
                    "raw_ioc_count": len(raw_iocs),
                }
        else:
            result["details"] = {"query_status": query_status}
    except Exception as e:
        result["details"] = {"error": str(e)}

    return result