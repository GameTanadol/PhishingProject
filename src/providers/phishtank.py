import threading
import time
from typing import Dict, Any

from ..utils.http import post_form

_PHISHTANK_URL = "https://checkurl.phishtank.com/checkurl/"
_RATE_LIMIT_COOLDOWN_SEC = 60.0
_LOCK = threading.Lock()
_COOLDOWN_UNTIL = 0.0


def _ensure_scheme(url: str) -> str:
    u = (url or "").strip()
    if u and not u.startswith(("http://", "https://")):
        return f"https://{u}"
    return u


def check_phishtank_url(url: str, api_key: str = "") -> Dict[str, Any]:
    """Check URL against PhishTank (optional API key).

    API: https://checkurl.phishtank.com/checkurl/
    - Verified & valid phishing => +60
    - In database, pending verification => +20 (weak early-warning signal)
    - Verified invalid / not in database => 0
    """
    global _COOLDOWN_UNTIL

    result: Dict[str, Any] = {
        "name": "PhishTank",
        "category": "provider",
        "hit": False,
        "weight": 0,
        "details": {},
    }

    target_url = _ensure_scheme(url)
    if not target_url:
        result["details"] = {"error": "Empty URL"}
        return result

    now = time.time()
    with _LOCK:
        if now < _COOLDOWN_UNTIL:
            result["details"] = {
                "error": "Skipped due to recent PhishTank rate limit cooldown",
                "rate_limited": True,
            }
            return result

    try:
        data: Dict[str, str] = {"url": target_url, "format": "json"}
        if api_key:
            data["app_key"] = api_key

        resp, status, err = post_form(_PHISHTANK_URL, data, timeout=15)

        if status in (429, 509):
            with _LOCK:
                _COOLDOWN_UNTIL = time.time() + _RATE_LIMIT_COOLDOWN_SEC
            result["details"] = {
                "error": err or f"Rate limited (HTTP {status})",
                "status": status,
                "rate_limited": True,
            }
            return result

        if err:
            result["details"] = {"error": err, "status": status}
            return result
        if not isinstance(resp, dict):
            result["details"] = {"error": "Invalid JSON", "status": status}
            return result

        # PhishTank อาจคืน errortext แม้ status 200 (เช่น key ผิดหรือเกินโควตา)
        if resp.get("errortext"):
            err_text = str(resp.get("errortext"))
            is_limit = any(
                k in err_text.lower() for k in ("limit", "quota", "throttle", "rate")
            )
            if is_limit:
                with _LOCK:
                    _COOLDOWN_UNTIL = time.time() + _RATE_LIMIT_COOLDOWN_SEC
            result["details"] = {
                "error": err_text,
                "status": status,
                "rate_limited": is_limit,
            }
            return result

        res_obj = resp.get("results")
        if not isinstance(res_obj, dict):
            result["details"] = {"error": "Missing results object", "status": status}
            return result

        in_database = bool(res_obj.get("in_database", False))
        verified = bool(res_obj.get("verified", False))
        valid = bool(res_obj.get("valid", False))

        result["details"] = {
            "in_database": in_database,
            "verified": verified,
            "valid": valid,
            "phish_id": res_obj.get("phish_id"),
            "phish_detail_page": res_obj.get("phish_detail_page"),
            "verified_at": res_obj.get("verified_at"),
        }

        if in_database and valid:
            # ยืนยันแล้วว่าเป็น phishing จริง
            result["hit"] = True
            result["weight"] = 60
        elif in_database and not verified:
            # เพิ่งถูกรายงานเข้ามา รอ community verify — ให้สัญญาณอ่อนไว้ช่วยเสริมกับตัวอื่น
            result["hit"] = True
            result["weight"] = 20
    except Exception as e:
        result["details"] = {"error": str(e)}

    return result