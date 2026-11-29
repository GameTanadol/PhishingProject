from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Set
from urllib.parse import quote, urlparse

from ..utils.http import fetch_json

_THREAT_KEYWORDS = (
    "phish",
    "scam",
    "fraud",
    "credential",
    "spoof",
    "impersonat",
    "typosquat",
    "malware",
    "ransomware",
    "trojan",
    "stealer",
    "c2",
    "botnet",
    "malicious",
    "banking",
)

_WHITELIST_SOURCES = (
    "whitelist",
    "alexa",
    "majestic",
    "akamai",
    "cisco_umbrella",
    "false_positive",
)

_RECENT_DAYS = 180


def _clean_domain(raw: str) -> str:
    text = (raw or "").strip().lower()
    if not text:
        return ""
    if "://" in text:
        host = urlparse(text).hostname or ""
    else:
        host = text.split("/", 1)[0].split(":", 1)[0]
    return host.strip(".")


def _is_recent(iso_ts: Any, cutoff: datetime) -> bool:
    if not iso_ts or not isinstance(iso_ts, str):
        return False
    try:
        ts = iso_ts.strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(ts)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt >= cutoff
    except Exception:
        return False


def check_otx_domain(domain: str, api_key: str = "") -> Dict[str, Any]:
    """Check AlienVault OTX domain general info.

    Uses pulse count, phishing/threat tags, pulse recency, and OTX whitelist
    validations to assign a tiered weight (+15 / +25 / +35) without extra API calls.
    """
    result: Dict[str, Any] = {
        "name": "OTX",
        "category": "provider",
        "hit": False,
        "weight": 0,
        "details": {},
    }

    clean_dom = _clean_domain(domain)
    if not clean_dom:
        result["details"] = {"error": "Empty domain"}
        return result

    try:
        headers: Dict[str, str] = {}
        if api_key:
            headers["X-OTX-API-KEY"] = api_key

        encoded_dom = quote(clean_dom, safe="")
        url = f"https://otx.alienvault.com/api/v1/indicators/domain/{encoded_dom}/general"
        data, status, err = fetch_json(url, headers=headers, timeout=15)
        if err or not isinstance(data, dict):
            result["details"] = {"error": err or f"HTTP {status}", "status": status}
            return result

        # เช็คว่า OTX เองระบุว่าโดเมนอยู่ใน whitelist / top domain หรือไม่
        validations = data.get("validation")
        whitelisted = False
        if isinstance(validations, list):
            for v in validations:
                if not isinstance(v, dict):
                    continue
                src = str(v.get("source") or "").lower()
                name = str(v.get("name") or "").lower()
                if any(w in src or w in name for w in _WHITELIST_SOURCES):
                    whitelisted = True
                    break

        pulse_info = data.get("pulse_info") or {}
        count = int(pulse_info.get("count", 0) or 0)
        pulses = pulse_info.get("pulses")
        if not isinstance(pulses, list):
            pulses = []

        cutoff = datetime.now(timezone.utc) - timedelta(days=_RECENT_DAYS)
        threat_pulses = 0
        recent_pulses = 0
        collected_tags: Set[str] = set()
        sample_names: List[str] = []

        for p in pulses:
            if not isinstance(p, dict):
                continue
            p_name = str(p.get("name") or "").strip()
            p_tags = p.get("tags") if isinstance(p.get("tags"), list) else []
            tag_strs = [str(t).strip().lower() for t in p_tags if t]
            collected_tags.update(tag_strs)

            haystack = f"{p_name.lower()} {' '.join(tag_strs)}"
            if any(kw in haystack for kw in _THREAT_KEYWORDS):
                threat_pulses += 1
            if _is_recent(p.get("modified") or p.get("created"), cutoff):
                recent_pulses += 1
            if p_name and len(sample_names) < 5:
                sample_names.append(p_name)

        result["details"] = {
            "pulses": count,
            "threat_pulses": threat_pulses,
            "recent_pulses": recent_pulses,
            "whitelisted": whitelisted,
            "tags": sorted(collected_tags)[:10],
            "sample_pulses": sample_names,
        }

        if count > 0:
            # ถ้า OTX whitelist ไว้และไม่มี pulse แนว phishing/malware เลย ไม่ flag เพื่อลด false positive
            if whitelisted and threat_pulses == 0:
                return result

            if threat_pulses >= 3 or (
                threat_pulses >= 1 and recent_pulses >= 1 and count >= 2
            ):
                result["hit"] = True
                result["weight"] = 35
            elif threat_pulses >= 1 or count >= 5:
                result["hit"] = True
                result["weight"] = 25
            else:
                result["hit"] = True
                result["weight"] = 15
    except Exception as e:
        result["details"] = {"error": str(e)}

    return result