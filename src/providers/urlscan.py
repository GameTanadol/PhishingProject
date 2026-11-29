from typing import Dict, Any, List, Set
from urllib.parse import quote, urlparse

from ..utils.http import fetch_json, post_json


def _clean_domain(raw: str) -> str:
    text = (raw or "").strip().lower()
    if not text:
        return ""
    if "://" in text:
        host = urlparse(text).hostname or ""
    else:
        host = text.split("/", 1)[0].split(":", 1)[0]
    return host.strip(".")


def _ensure_scheme(url: str) -> str:
    u = (url or "").strip()
    if u and not u.startswith(("http://", "https://")):
        return f"https://{u}"
    return u


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def search_urlscan_domain(domain: str, api_key: str = "") -> Dict[str, Any]:
    """Search urlscan.io for observations and verdicts on a domain.

    Only marks hit=True when urlscan actually reports a malicious verdict/score
    (never just because the domain was previously scanned).
    - Multiple malicious verdicts or score >= 80 => +45
    - Single malicious verdict or score >= 50 => +30
    """
    result: Dict[str, Any] = {
        "name": "urlscan.io search",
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
        headers = {"Accept": "application/json"}
        clean_key = (api_key or "").strip()
        if clean_key:
            headers["API-Key"] = clean_key

        q = quote(f"domain:{clean_dom}", safe=":")
        data, status, err = fetch_json(
            f"https://urlscan.io/api/v1/search/?q={q}&size=20",
            headers=headers,
            timeout=15,
        )
        if err or not isinstance(data, dict):
            result["details"] = {"error": err or f"HTTP {status}", "status": status}
            return result

        total = _safe_int(data.get("total"), 0)
        entries = data.get("results")
        if not isinstance(entries, list):
            entries = []

        urls: List[str] = []
        seen_urls: Set[str] = set()
        malicious_count = 0
        max_score = 0
        categories: Set[str] = set()
        brands: Set[str] = set()
        sample_reports: List[str] = []

        for entry in entries[:20]:
            if not isinstance(entry, dict):
                continue
            page = entry.get("page") if isinstance(entry.get("page"), dict) else {}
            page_url = str(page.get("url") or "").strip()
            if page_url and page_url not in seen_urls and len(urls) < 10:
                seen_urls.add(page_url)
                urls.append(page_url)

            # ตรวจ verdict จริงจาก urlscan (ไม่นับแค่ total > 0)
            verdicts = entry.get("verdicts") if isinstance(entry.get("verdicts"), dict) else {}
            overall = verdicts.get("overall") if isinstance(verdicts.get("overall"), dict) else {}
            stats = entry.get("stats") if isinstance(entry.get("stats"), dict) else {}

            is_mal = bool(overall.get("malicious", False)) or _safe_int(stats.get("malicious"), 0) > 0
            score = _safe_int(overall.get("score"), 0)
            if score > max_score:
                max_score = score
            if is_mal:
                malicious_count += 1
                report_link = str(entry.get("result") or "").strip()
                if report_link and len(sample_reports) < 5:
                    sample_reports.append(report_link)

            raw_cats = overall.get("categories")
            if isinstance(raw_cats, list):
                categories.update(str(c).strip().lower() for c in raw_cats if c)
            raw_brands = overall.get("brands")
            if isinstance(raw_brands, list):
                brands.update(str(b).strip() for b in raw_brands if b)

        result["details"] = {
            "total": total,
            "malicious_count": malicious_count,
            "max_score": max_score,
            "categories": sorted(categories)[:10],
            "brands": sorted(brands)[:10],
            "sample_urls": urls,
            "sample_reports": sample_reports,
        }

        if malicious_count >= 2 or max_score >= 80:
            result["hit"] = True
            result["weight"] = 45
        elif malicious_count >= 1 or max_score >= 50:
            result["hit"] = True
            result["weight"] = 30
    except Exception as e:
        result["details"] = {"error": str(e)}

    return result


def submit_to_urlscan(
    url: str, api_key: str = "", visibility: str = "unlisted"
) -> Dict[str, Any]:
    """Submit a URL to urlscan.io (optional).

    Submission only queues a scan and is NEVER a malicious reputation hit (hit=False, weight=0).
    """
    result: Dict[str, Any] = {
        "name": "urlscan.io submit",
        "category": "provider",
        "hit": False,
        "weight": 0,
        "details": {},
    }

    clean_key = (api_key or "").strip()
    if not clean_key:
        result["details"] = {"error": "missing API key"}
        return result

    target_url = _ensure_scheme(url)
    if not target_url:
        result["details"] = {"error": "empty URL"}
        return result

    try:
        headers = {"API-Key": clean_key}
        body = {"url": target_url, "visibility": visibility}
        data, status, err = post_json(
            "https://urlscan.io/api/v1/scan/", body, headers=headers, timeout=15
        )
        if err or not isinstance(data, dict):
            result["details"] = {"error": err or f"HTTP {status}", "status": status}
            return result

        uuid = data.get("uuid")
        result["details"] = {
            "submitted": bool(uuid),
            "uuid": uuid,
            "result_url": data.get("result"),
            "api_url": data.get("api"),
            "visibility": data.get("visibility", visibility),
        }
    except Exception as e:
        result["details"] = {"error": str(e)}

    return result