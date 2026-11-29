import base64
import time
from typing import Dict, Any, Optional, Tuple

from ..utils.http import post_form, fetch_json


def _ensure_scheme(url: str) -> str:
    u = (url or "").strip()
    if u and not u.startswith(("http://", "https://")):
        return f"https://{u}"
    return u


def _b64url(s: str) -> str:
    """Encode string to base64url format without padding."""
    return base64.urlsafe_b64encode(s.encode("utf-8")).decode("ascii").strip("=")


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def _submit_url_for_analysis(
    url: str, headers: Dict[str, str]
) -> Tuple[Optional[str], Optional[int], Optional[str]]:
    """Submit URL for fresh analysis and return (analysis_id, http_status, error)."""
    data, status, err = post_form(
        "https://www.virustotal.com/api/v3/urls",
        {"url": url},
        headers=headers,
        timeout=15,
    )
    if err or not isinstance(data, dict):
        return None, status, f"Submit failed: {err or f'HTTP {status}'}"

    analysis_id = (data.get("data") or {}).get("id")
    if not analysis_id:
        return None, status, "No analysis ID in response"
    return str(analysis_id), status, None


def _score_vt_attributes(
    stats: Dict[str, Any],
    analysis_results: Dict[str, Any],
    reputation: int,
    categories: Dict[str, Any],
    source: str,
) -> Tuple[bool, int, Dict[str, Any]]:
    malicious = _safe_int(stats.get("malicious"), 0)
    suspicious = _safe_int(stats.get("suspicious"), 0)
    harmless = _safe_int(stats.get("harmless"), 0)
    total_scanners = sum(_safe_int(v, 0) for v in stats.values())

    vendor_results = []
    phishing_vendors = 0

    if isinstance(analysis_results, dict):
        for vendor, info in analysis_results.items():
            if not isinstance(info, dict):
                continue
            category = str(info.get("category") or "").lower()
            result_type = str(info.get("result") or "")
            if category in ("malicious", "suspicious"):
                vendor_results.append(
                    {
                        "vendor": vendor,
                        "category": category,
                        "result": result_type,
                    }
                )
                if "phish" in result_type.lower():
                    phishing_vendors += 1

    vendor_results.sort(key=lambda x: x["vendor"])

    details = {
        "summary": f"{malicious}/{total_scanners} security vendors flagged as malicious",
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "total_scanners": total_scanners,
        "phishing_vendors": phishing_vendors,
        "reputation": reputation,
        "categories": categories if isinstance(categories, dict) else {},
        "detections": vendor_results,
        "source": source,
    }

    total_engines = malicious + suspicious + harmless
    if total_engines <= 0:
        return False, 0, details

    malicious_ratio = (malicious + suspicious) / total_engines

    # ไล่ระดับน้ำหนักตามจำนวน vendor เพื่อกัน 1 vendor ขาประจำทำให้เกิด false positive
    if (
        malicious >= 5
        or phishing_vendors >= 3
        or malicious_ratio >= 0.15
        or reputation <= -50
    ):
        return True, 60, details
    if (
        malicious >= 2
        or phishing_vendors >= 2
        or (malicious == 1 and suspicious >= 2)
    ):
        return True, 40, details
    if malicious == 1 or suspicious >= 2:
        return True, 20, details
    if suspicious == 1:
        return True, 10, details

    return False, 0, details


def check_vt_url(url: str, api_key: str = "") -> Dict[str, Any]:
    """Check URL on VirusTotal v3 using lookup-first strategy to save API quota.

    1. GET /api/v3/urls/{url_id} first (1 API call, fast)
    2. Only if 404 (unseen URL), POST /api/v3/urls and poll /analyses/{id}
    """
    result: Dict[str, Any] = {
        "name": "VirusTotal",
        "category": "provider",
        "hit": False,
        "weight": 0,
        "details": {},
    }

    clean_key = (api_key or "").strip()
    if not clean_key:
        result["details"] = {"error": "Missing VT API key"}
        return result

    target_url = _ensure_scheme(url)
    if not target_url:
        result["details"] = {"error": "Empty URL"}
        return result

    try:
        headers = {"x-apikey": clean_key}
        url_id = _b64url(target_url)

        # Step 1: Lookup existing VT report first (ประหยัดโควตาและไม่ต้องรอ sleep)
        data, http_status, err = fetch_json(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers=headers,
            timeout=15,
        )

        if http_status == 429:
            result["details"] = {
                "error": "VirusTotal API rate limit / quota exceeded (HTTP 429)",
                "status": 429,
                "rate_limited": True,
            }
            return result

        if not err and isinstance(data, dict) and isinstance(data.get("data"), dict):
            attrs = data["data"].get("attributes") or {}
            stats = attrs.get("last_analysis_stats") or {}
            if stats:
                hit, weight, details = _score_vt_attributes(
                    stats=stats,
                    analysis_results=attrs.get("last_analysis_results") or {},
                    reputation=_safe_int(attrs.get("reputation"), 0),
                    categories=attrs.get("categories") or {},
                    source="cached_report",
                )
                result["hit"] = hit
                result["weight"] = weight
                result["details"] = details
                return result

        # Step 2: ถ้าไม่เคยมีใน VT (404) ค่อย submit เพื่อสแกนใหม่
        if http_status != 404 and err:
            result["details"] = {"error": err, "status": http_status}
            return result

        analysis_id, sub_status, submit_error = _submit_url_for_analysis(
            target_url, headers
        )
        if submit_error or not analysis_id:
            result["details"] = {
                "error": submit_error or "Submit failed",
                "status": sub_status,
                "rate_limited": sub_status == 429,
            }
            return result

        # Step 3: Poll /analyses/{id} (สูงสุด 3 รอบ) และใช้ผลจาก response นี้เลย
        analysis_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
        analysis_attrs: Dict[str, Any] = {}
        analysis_status = "queued"

        for attempt in range(3):
            a_data, a_http, a_err = fetch_json(analysis_url, headers=headers, timeout=15)
            if a_http == 429:
                result["details"] = {
                    "error": "VirusTotal rate limit during poll (HTTP 429)",
                    "status": 429,
                    "rate_limited": True,
                }
                return result
            if a_err or not isinstance(a_data, dict):
                result["details"] = {
                    "error": f"Analysis status check failed: {a_err or f'HTTP {a_http}'}",
                    "status": a_http,
                }
                return result

            analysis_attrs = (a_data.get("data") or {}).get("attributes") or {}
            analysis_status = str(analysis_attrs.get("status") or "")
            if analysis_status not in ("queued", "in-progress"):
                break
            if attempt < 2:
                time.sleep(3)

        if analysis_status not in ("completed", "trusted-verdict"):
            result["details"] = {
                "error": f"Analysis not completed. Status: {analysis_status}",
                "analysis_id": analysis_id,
            }
            return result

        stats = analysis_attrs.get("stats") or {}
        results_map = analysis_attrs.get("results") or {}
        hit, weight, details = _score_vt_attributes(
            stats=stats,
            analysis_results=results_map,
            reputation=0,
            categories={},
            source="fresh_analysis",
        )
        result["hit"] = hit
        result["weight"] = weight
        result["details"] = details
    except Exception as e:
        result["details"] = {"error": f"Failed to process VT results: {str(e)}"}

    return result