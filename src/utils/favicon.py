"""Favicon hashing for brand-clone detection."""

import base64
from typing import List, Optional, Set
from urllib.parse import unquote_to_bytes, urljoin, urlparse

import mmh3
import requests
from bs4 import BeautifulSoup

_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0.0.0 Safari/537.36"
    ),
    "Accept": "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8",
}

_MAX_FAVICON_BYTES = 2 * 1024 * 1024  # 2 MB safety cap


def _ensure_scheme(url: str) -> str:
    u = (url or "").strip()
    if u and not u.startswith(("http://", "https://")):
        return f"https://{u}"
    return u


def _shodan_mmh3(raw_bytes: bytes) -> int:
    b64 = base64.encodebytes(raw_bytes)
    return mmh3.hash(b64)


def _is_likely_html_or_text(content: bytes, content_type: str) -> bool:
    ct = (content_type or "").lower()
    if "image/" in ct or "icon" in ct:
        return False
    if any(bad in ct for bad in ("text/html", "application/json", "application/xhtml")):
        return True
    head = content[:256].lstrip().lower()
    if head.startswith((b"<!doctype html", b"<html", b"<head", b"<body", b"{")):
        return True
    return False


def _decode_data_uri(data_uri: str) -> Optional[bytes]:
    try:
        header, payload = data_uri.split(",", 1)
        if ";base64" in header.lower():
            return base64.b64decode(payload)
        return unquote_to_bytes(payload)
    except Exception:
        return None


def _favicon_candidates(page_url: str, html: str = "") -> List[str]:
    base_url = _ensure_scheme(page_url)
    primary: List[str] = []
    secondary: List[str] = []

    if html:
        try:
            soup = BeautifulSoup(html, "lxml")
            for link in soup.find_all("link"):
                rel_val = link.get("rel")
                if isinstance(rel_val, list):
                    rel_tokens = [str(r).lower() for r in rel_val]
                elif isinstance(rel_val, str):
                    rel_tokens = rel_val.lower().split()
                else:
                    continue

                if not any("icon" in tok for tok in rel_tokens):
                    continue

                href = (link.get("href") or "").strip()
                if not href:
                    continue

                resolved = (
                    href if href.lower().startswith("data:") else urljoin(base_url, href)
                )
                if (
                    "icon" in rel_tokens
                    and "apple-touch-icon" not in rel_tokens
                    and "mask-icon" not in rel_tokens
                ):
                    if resolved not in primary:
                        primary.append(resolved)
                else:
                    if resolved not in secondary:
                        secondary.append(resolved)
        except Exception:
            pass

    candidates = primary + secondary

    parsed = urlparse(base_url)
    if parsed.netloc:
        default_ico = f"{parsed.scheme or 'https'}://{parsed.netloc}/favicon.ico"
        if default_ico not in candidates:
            candidates.append(default_ico)

    return candidates


def _fetch_icon_bytes(fav_url: str, timeout: float) -> Optional[bytes]:
    if fav_url.lower().startswith("data:"):
        raw = _decode_data_uri(fav_url)
        return raw if raw and len(raw) <= _MAX_FAVICON_BYTES else None

    resp = requests.get(
        fav_url,
        timeout=timeout,
        allow_redirects=True,
        headers=_HEADERS,
        stream=True,
    )
    if resp.status_code != 200:
        return None

    chunks = []
    total = 0
    for chunk in resp.iter_content(chunk_size=16384):
        if not chunk:
            continue
        total += len(chunk)
        if total > _MAX_FAVICON_BYTES:
            return None
        chunks.append(chunk)

    content = b"".join(chunks)
    if not content:
        return None
    if _is_likely_html_or_text(content, resp.headers.get("Content-Type", "")):
        return None
    return content


def get_favicon_hash(url: str, html: str = "", timeout: float = 5.0) -> Optional[int]:
    try:
        for fav_url in _favicon_candidates(url, html):
            try:
                raw = _fetch_icon_bytes(fav_url, timeout=timeout)
                if raw:
                    return _shodan_mmh3(raw)
            except Exception:
                continue
        return None
    except Exception:
        return None


def get_favicon_hashes(
    url: str, html: str = "", timeout: float = 5.0, max_icons: int = 3
) -> Set[int]:
    hashes: Set[int] = set()
    try:
        for fav_url in _favicon_candidates(url, html):
            if len(hashes) >= max_icons:
                break
            try:
                raw = _fetch_icon_bytes(fav_url, timeout=timeout)
                if raw:
                    hashes.add(_shodan_mmh3(raw))
            except Exception:
                continue
    except Exception:
        pass
    return hashes