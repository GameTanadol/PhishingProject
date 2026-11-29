import csv
import io
import threading
import time
from typing import Dict, Any, List, Tuple
from urllib.parse import quote, urlparse

from ..utils.http import fetch_json, fetch_text

_PHISHSTATS_API_URL = "https://api.phishstats.info/api/phishing"
_PHISHSTATS_CSV_URL = "https://phishstats.info/phish_score.csv"
_CSV_CACHE_TTL = 1800  # แคช CSV fallback 30 นาที
_CSV_LOCK = threading.Lock()
_CSV_CACHE: Dict[str, Any] = {
    "fetched_at": 0.0,
    "by_host": {},  # host -> list[{"url": str, "score": float, "date": str}]
    "size": 0,
}


def _ensure_scheme(url: str) -> str:
    u = (url or "").strip()
    if u and not u.startswith(("http://", "https://")):
        return f"https://{u}"
    return u


def _extract_host(url: str) -> str:
    p = urlparse(_ensure_scheme(url))
    host = (p.hostname or "").lower()
    return host[4:] if host.startswith("www.") else host


def _normalize_url_key(url: str) -> str:
    p = urlparse(_ensure_scheme(url))
    host = (p.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    path = (p.path or "").rstrip("/")
    query = f"?{p.query}" if p.query else ""
    return f"{host}{path}{query}"


def _safe_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _load_csv_fallback() -> Tuple[Dict[str, List[Dict[str, Any]]], str]:
    """Download and cache PhishStats CSV feed as fallback when API is rate-limited."""
    now = time.time()
    with _CSV_LOCK:
        if _CSV_CACHE["size"] > 0 and (now - _CSV_CACHE["fetched_at"]) < _CSV_CACHE_TTL:
            return _CSV_CACHE["by_host"], ""

    text, status, err, _ = fetch_text(
        _PHISHSTATS_CSV_URL, timeout=20, max_bytes=15 * 1024 * 1024, retries=1
    )
    if err or not text:
        with _CSV_LOCK:
            if _CSV_CACHE["size"] > 0:
                return _CSV_CACHE["by_host"], ""
        return {}, (err or f"HTTP {status}")

    by_host: Dict[str, List[Dict[str, Any]]] = {}
    count = 0
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            row = next(csv.reader(io.StringIO(line)))
            if len(row) < 3:
                continue
            # รูปแบบมาตรฐาน: Date, Score, URL, IP
            date_str = row[0].strip().strip('"')
            score = _safe_float(row[1].strip().strip('"'), 0.0)
            row_url = row[2].strip().strip('"')
            host = _extract_host(row_url)
            if not host:
                continue
            bucket = by_host.setdefault(host, [])
            if len(bucket) < 10:
                bucket.append({"url": row_url, "score": score, "date": date_str})
            count += 1
        except Exception:
            continue

    with _CSV_LOCK:
        _CSV_CACHE["fetched_at"] = now
        _CSV_CACHE["by_host"] = by_host
        _CSV_CACHE["size"] = count
        return by_host, ""


def _evaluate_matches(
    records: List[Dict[str, Any]], target_url_key: str, target_host: str
) -> Tuple[bool, float, List[str], str]:
    """Filter records to verified host matches and compute best score."""
    exact = False
    max_score = 0.0
    matched_urls: List[str] = []
    last_seen = ""

    for rec in records:
        if not isinstance(rec, dict):
            continue
        rec_url = str(rec.get("url") or "").strip()
        if not rec_url:
            continue
        rec_host = _extract_host(rec_url)
        # กัน false positive จาก substring match เช่น bank.com ไปตรงกับ notbank.com
        if rec_host != target_host:
            continue

        score = _safe_float(rec.get("score"), 0.0)
        if score > max_score:
            max_score = score
        if _normalize_url_key(rec_url) == target_url_key:
            exact = True
        if rec_url not in matched_urls and len(matched_urls) < 5:
            matched_urls.append(rec_url)
        if not last_seen:
            last_seen = str(rec.get("date") or rec.get("created_at") or "")

    return exact, max_score, matched_urls, last_seen


def check_phishstats_url(url: str, api_key: str = "") -> Dict[str, Any]:
    """Check PhishStats API (with CSV feed fallback) for a URL/host.

    API: GET https://api.phishstats.info/api/phishing?_where=(url,like,~{host}~)&_sort=-id&_size=10
    Fallback CSV: https://phishstats.info/phish_score.csv (cached 30 min)
    """
    result: Dict[str, Any] = {
        "name": "PhishStats",
        "category": "provider",
        "hit": False,
        "weight": 0,
        "details": {},
    }

    target_host = _extract_host(url)
    target_url_key = _normalize_url_key(url)
    if not target_host:
        result["details"] = {"error": "Invalid or empty URL"}
        return result

    try:
        headers: Dict[str, str] = {}
        if api_key:
            headers["X-API-Key"] = api_key

        where_clause = quote(f"(url,like,~{target_host}~)", safe="(),~")
        api_url = f"{_PHISHSTATS_API_URL}?_where={where_clause}&_sort=-id&_size=10"

        data, status, err = fetch_json(api_url, headers=headers, timeout=15)
        source_used = "api"
        records: List[Dict[str, Any]] = []

        if not err and isinstance(data, list):
            records = data
        else:
            # ถ้า API ติด quota / 429 / error ให้ fallback ไปใช้ CSV feed ที่แคชไว้
            by_host, csv_err = _load_csv_fallback()
            if csv_err:
                result["details"] = {
                    "error": err or f"HTTP {status}",
                    "fallback_error": csv_err,
                    "status": status,
                }
                return result
            source_used = "csv_fallback"
            records = by_host.get(target_host, [])

        exact, max_score, matched_urls, last_seen = _evaluate_matches(
            records, target_url_key, target_host
        )

        is_phishing = bool(matched_urls)
        result["details"] = {
            "is_phishing": is_phishing,
            "exact_match": exact,
            "max_score": max_score,
            "match_count": len(matched_urls),
            "matched_urls": matched_urls,
            "source": source_used,
            "last_seen": last_seen or "unknown",
        }

        if is_phishing:
            result["hit"] = True
            if exact or max_score >= 8.0:
                result["weight"] = 50
            elif max_score >= 6.0:
                result["weight"] = 40
            elif max_score >= 3.0:
                result["weight"] = 30
            else:
                result["weight"] = 20
    except Exception as e:
        result["details"] = {"error": str(e)}

    return result