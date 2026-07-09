import time
from typing import Optional, Tuple, Dict, Any

import requests


DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/122.0 Safari/537.36 PD/1.0"
)


def _limited_get(
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    params: Optional[Dict[str, Any]] = None,
    timeout: float = 10.0,
    max_redirects: int = 3,
    max_bytes: Optional[int] = None,
    retries: int = 1,
) -> Tuple[Optional[bytes], Optional[requests.Response], Optional[str], str]:
    """Perform a GET with a manual redirect limit and optional size cap.

    Returns (content_bytes or None, last_response or None, error_message or None, final_url)
    """
    sess = requests.Session()
    sess.headers.update({"User-Agent": DEFAULT_UA})
    if headers:
        sess.headers.update(headers)

    attempt = 0
    last_err: Optional[str] = None
    while attempt <= retries:
        attempt += 1
        try:
            current_url = url
            remaining_redirects = max_redirects
            resp: Optional[requests.Response] = None
            while True:
                resp = sess.get(current_url, params=params, timeout=timeout, allow_redirects=False, stream=True)
                if 300 <= resp.status_code < 400 and "Location" in resp.headers and remaining_redirects > 0:
                    current_url = requests.compat.urljoin(current_url, resp.headers["Location"])
                    remaining_redirects -= 1
                    continue
                break

            content = b""
            if max_bytes is None:
                content = resp.content
            else:
                for chunk in resp.iter_content(chunk_size=8192):
                    if chunk:
                        content += chunk
                        if len(content) > max_bytes:
                            content = content[:max_bytes]
                            break

            # 429 is throttling, not a dead target — a single hit is often
            # transient (scanner traffic tripped a rate limiter). Back off
            # and retry before treating it as unreachable; only give up once
            # retries are exhausted.
            if resp.status_code == 429 and attempt <= retries:
                retry_after = resp.headers.get("Retry-After")
                try:
                    delay = min(float(retry_after), 5.0) if retry_after else 1.5 * attempt
                except (TypeError, ValueError):
                    delay = 1.5 * attempt
                time.sleep(delay)
                continue

            return content, resp, None, current_url
        except Exception as e:
            last_err = str(e)
            time.sleep(0.35)
            continue
    return None, None, last_err or "Unknown error", url


def fetch_text(
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    params: Optional[Dict[str, Any]] = None,
    timeout: float = 10.0,
    max_redirects: int = 3,
    max_bytes: Optional[int] = 2 * 1024 * 1024,
    retries: int = 1,
    encoding: Optional[str] = None,
) -> Tuple[Optional[str], Optional[int], Optional[str], str]:
    """Fetch text content with safety limits. Returns (text, status_code, error, final_url)."""
    content, resp, err, final_url = _limited_get(
        url,
        headers=headers,
        params=params,
        timeout=timeout,
        max_redirects=max_redirects,
        max_bytes=max_bytes,
        retries=retries,
    )
    if err:
        return None, None, err, final_url
    if resp is None:
        return None, None, "No response", final_url
    try:
        enc = encoding or resp.encoding or "utf-8"
        text = content.decode(enc, errors="replace") if content is not None else ""
        return text, resp.status_code, None, final_url
    except Exception as e:
        return None, resp.status_code if resp else None, str(e), final_url


def fetch_json(
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    params: Optional[Dict[str, Any]] = None,
    timeout: float = 10.0,
    max_redirects: int = 3,
    max_bytes: Optional[int] = 2 * 1024 * 1024,
    retries: int = 1,
) -> Tuple[Optional[dict], Optional[int], Optional[str]]:
    """Fetch JSON with safety limits. Returns (json_obj, status_code, error)."""
    text, status, err, _ = fetch_text(
        url,
        headers=headers,
        params=params,
        timeout=timeout,
        max_redirects=max_redirects,
        max_bytes=max_bytes,
        retries=retries,
    )
    if err:
        return None, status, err
    try:
        import json

        return json.loads(text or ""), status, None
    except Exception as e:
        return None, status, f"JSON decode error: {e}"


def post_json(
    url: str,
    body: dict,
    *,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 10.0,
    retries: int = 1,
) -> Tuple[Optional[dict], Optional[int], Optional[str]]:
    """POST JSON and parse JSON response. Returns (json_obj, status_code, error)."""
    sess = requests.Session()
    sess.headers.update({"User-Agent": DEFAULT_UA, "Content-Type": "application/json"})
    if headers:
        sess.headers.update(headers)

    last_err: Optional[str] = None
    attempt = 0
    while attempt <= retries:
        attempt += 1
        try:
            resp = sess.post(url, json=body, timeout=timeout)
            try:
                data = resp.json()
            except Exception:
                data = None
            if resp.status_code >= 400:
                return data, resp.status_code, f"HTTP {resp.status_code}"
            return data, resp.status_code, None
        except Exception as e:
            last_err = str(e)
            time.sleep(0.35)
            continue
    return None, None, last_err or "Unknown error"


def post_form(
    url: str,
    data: Dict[str, Any],
    *,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 10.0,
    retries: int = 1,
) -> Tuple[Optional[dict], Optional[int], Optional[str]]:
    """POST form data, parse JSON if available. Returns (json or None, status_code, error)."""
    sess = requests.Session()
    sess.headers.update({"User-Agent": DEFAULT_UA})
    if headers:
        sess.headers.update(headers)

    last_err: Optional[str] = None
    attempt = 0
    while attempt <= retries:
        attempt += 1
        try:
            resp = sess.post(url, data=data, timeout=timeout)
            try:
                data_out = resp.json()
            except Exception:
                data_out = None
            if resp.status_code >= 400:
                return data_out, resp.status_code, f"HTTP {resp.status_code}"
            return data_out, resp.status_code, None
        except Exception as e:
            last_err = str(e)
            time.sleep(0.35)
            continue
    return None, None, last_err or "Unknown error"

