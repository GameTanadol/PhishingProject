import json
import re
import time
from typing import Optional, Tuple, Dict, Any

import requests


DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/124.0.0.0 Safari/537.36"
)

DEFAULT_HEADERS = {
    "User-Agent": DEFAULT_UA,
    "Accept-Language": "th-TH,th;q=0.9,en-US;q=0.8,en;q=0.7",
}

_META_CHARSET_RE = re.compile(
    rb'<meta[^>]+charset=["\']?\s*([a-zA-Z0-9_\-]+)', re.IGNORECASE
)
_CT_CHARSET_RE = re.compile(r"charset=([a-zA-Z0-9_\-]+)", re.IGNORECASE)


def _decode_bytes(
    content: bytes,
    resp: requests.Response,
    explicit_encoding: Optional[str] = None,
) -> str:
    """Decode HTTP response bytes accurately, preventing ISO-8859-1 mojibake on Thai pages."""
    if not content:
        return ""
    if explicit_encoding:
        return content.decode(explicit_encoding, errors="replace")

    ct = resp.headers.get("Content-Type", "")
    m_ct = _CT_CHARSET_RE.search(ct)
    if m_ct:
        header_enc = m_ct.group(1).strip()
        try:
            return content.decode(header_enc, errors="replace")
        except LookupError:
            pass

    m_meta = _META_CHARSET_RE.search(content[:4096])
    if m_meta:
        meta_enc = m_meta.group(1).decode("ascii", errors="ignore").strip()
        try:
            return content.decode(meta_enc, errors="replace")
        except LookupError:
            pass

    try:
        return content.decode("utf-8")
    except UnicodeDecodeError:
        pass

    apparent = getattr(resp, "apparent_encoding", None)
    if apparent:
        try:
            return content.decode(apparent, errors="replace")
        except LookupError:
            pass

    return content.decode("utf-8", errors="replace")


def _retry_delay(resp: Optional[requests.Response], attempt: int) -> float:
    if resp is not None:
        retry_after = resp.headers.get("Retry-After")
        if retry_after:
            try:
                return max(0.5, min(float(retry_after), 5.0))
            except (TypeError, ValueError):
                pass
    return min(1.5 * attempt, 5.0)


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
    """Perform a GET with a manual redirect limit and optional size cap."""
    with requests.Session() as sess:
        sess.headers.update(DEFAULT_HEADERS)
        if headers:
            sess.headers.update(headers)

        attempt = 0
        last_err: Optional[str] = None
        while attempt <= retries:
            attempt += 1
            try:
                current_url = url
                req_params = params
                remaining_redirects = max_redirects
                resp: Optional[requests.Response] = None

                while True:
                    resp = sess.get(
                        current_url,
                        params=req_params,
                        timeout=(timeout, timeout),
                        allow_redirects=False,
                        stream=True,
                    )
                    req_params = None
                    if (
                        300 <= resp.status_code < 400
                        and "Location" in resp.headers
                        and remaining_redirects > 0
                    ):
                        next_url = requests.compat.urljoin(
                            current_url, resp.headers["Location"]
                        )
                        resp.close()
                        current_url = next_url
                        remaining_redirects -= 1
                        continue
                    break

                try:
                    if max_bytes is None:
                        content = resp.content
                    else:
                        chunks = []
                        total = 0
                        for chunk in resp.iter_content(chunk_size=8192):
                            if not chunk:
                                continue
                            remaining = max_bytes - total
                            if len(chunk) > remaining:
                                chunks.append(chunk[:remaining])
                                break
                            chunks.append(chunk)
                            total += len(chunk)
                            if total >= max_bytes:
                                break
                        content = b"".join(chunks)
                finally:
                    resp.close()

                if resp.status_code == 429 and attempt <= retries:
                    time.sleep(_retry_delay(resp, attempt))
                    continue

                return content, resp, None, current_url
            except Exception as e:
                last_err = str(e)
                if attempt <= retries:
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
        text = _decode_bytes(content or b"", resp, explicit_encoding=encoding)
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
) -> Tuple[Optional[Any], Optional[int], Optional[str]]:
    """Fetch JSON with safety limits. Returns (json_obj, status_code, error)."""
    text, status, err, _ = fetch_text(
        url,
        headers=headers,
        params=params,
        timeout=timeout,
        max_redirects=max_redirects,
        max_bytes=max_bytes,
        retries=retries,
        encoding="utf-8",
    )
    if err:
        return None, status, err
    try:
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
) -> Tuple[Optional[Any], Optional[int], Optional[str]]:
    """POST JSON and parse JSON response. Returns (json_obj, status_code, error)."""
    with requests.Session() as sess:
        sess.headers.update(
            {"User-Agent": DEFAULT_UA, "Content-Type": "application/json"}
        )
        if headers:
            sess.headers.update(headers)

        last_err: Optional[str] = None
        attempt = 0
        while attempt <= retries:
            attempt += 1
            try:
                resp = sess.post(url, json=body, timeout=timeout)
                if resp.status_code == 429 and attempt <= retries:
                    time.sleep(_retry_delay(resp, attempt))
                    continue
                try:
                    data = resp.json()
                except Exception:
                    data = None
                if resp.status_code >= 400:
                    return data, resp.status_code, f"HTTP {resp.status_code}"
                return data, resp.status_code, None
            except Exception as e:
                last_err = str(e)
                if attempt <= retries:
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
) -> Tuple[Optional[Any], Optional[int], Optional[str]]:
    """POST form data, parse JSON if available. Returns (json or None, status_code, error)."""
    with requests.Session() as sess:
        sess.headers.update({"User-Agent": DEFAULT_UA})
        if headers:
            sess.headers.update(headers)

        last_err: Optional[str] = None
        attempt = 0
        while attempt <= retries:
            attempt += 1
            try:
                resp = sess.post(url, data=data, timeout=timeout)
                if resp.status_code == 429 and attempt <= retries:
                    time.sleep(_retry_delay(resp, attempt))
                    continue
                try:
                    data_out = resp.json()
                except Exception:
                    data_out = None
                if resp.status_code >= 400:
                    return data_out, resp.status_code, f"HTTP {resp.status_code}"
                return data_out, resp.status_code, None
            except Exception as e:
                last_err = str(e)
                if attempt <= retries:
                    time.sleep(0.35)
                continue
        return None, None, last_err or "Unknown error"