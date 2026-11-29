import re
from typing import Dict, Any, List
from urllib.parse import quote, urlparse

from bs4 import BeautifulSoup

from ..utils.http import fetch_text

_HIGH_CONFIDENCE_THREATS = (
    "phish",
    "scam",
    "fraud",
    "trojan",
    "malware",
    "ransomware",
    "stealer",
    "exploit",
    "botnet",
)


def _extract_host(url: str) -> str:
    text = (url or "").strip()
    if not text:
        return ""
    if not text.startswith(("http://", "https://")):
        text = f"https://{text}"
    host = (urlparse(text).hostname or "").lower().strip(".")
    return host[4:] if host.startswith("www.") else host


def _extract_threat_names(page_text: str) -> List[str]:
    match = re.search(
        r"Threat\s+names?\s*[:\-]?\s*([A-Za-z0-9_.,/\-\s]{2,120})",
        page_text,
        flags=re.IGNORECASE,
    )
    if not match:
        return []
    raw = match.group(1).strip()
    # ตัดส่วนหัวข้อถัดไปถ้าติดมา
    raw = re.split(r"\b(?:Domain|IP|Country|ASN|Last|First|Report)\b", raw, maxsplit=1)[0]
    names = [part.strip(" .,-:") for part in re.split(r"[,;/]+", raw) if part.strip(" .,-:")]
    return names[:5]


def check_scumware_url(url: str) -> Dict[str, Any]:
    """Check SCUMWARE.org domain report page (FREE - no API key required).

    Uses report page: GET https://www.scumware.org/report/{domain}.html
    - Found with known malware/phishing threat label => +30
    - Found in SCUMWARE report database => +20
    """
    result: Dict[str, Any] = {
        "name": "SCUMWARE",
        "category": "provider",
        "hit": False,
        "weight": 0,
        "details": {},
    }

    host = _extract_host(url)
    if not host:
        result["details"] = {"error": "Invalid or empty URL"}
        return result

    try:
        report_url = f"https://www.scumware.org/report/{quote(host, safe='.')}.html"
        html, status, err, _ = fetch_text(report_url, timeout=15, retries=1)

        if status == 404:
            result["details"] = {
                "found": False,
                "source": "scumware.org",
                "report_url": report_url,
            }
            return result

        if err or not html:
            result["details"] = {
                "error": err or f"HTTP {status}",
                "status": status,
                "report_url": report_url,
            }
            return result

        soup = BeautifulSoup(html, "lxml")
        page_text = soup.get_text(" ", strip=True)
        lower_text = page_text.lower()

        # เช็คข้อความ "ไม่พบข้อมูล" ก่อนเสมอ เพื่อกัน false positive จากคำว่า threat ในประโยคปฏิเสธ
        no_info_markers = (
            "we don't have any information related to this query",
            "we do not have any information related to this query",
            "no information related to this query",
        )
        if any(marker in lower_text for marker in no_info_markers):
            result["details"] = {
                "found": False,
                "source": "scumware.org",
                "report_url": report_url,
            }
            return result

        # เช็คข้อความยืนยันว่าพบรายงานจริงบน SCUMWARE
        has_report = bool(
            re.search(r"we\s+have\s+found\s+.+?\s+reports?\s+related\s+to\s+this\s+query", lower_text)
            or "below you can find few information about" in lower_text
            or "threat names" in lower_text
        )

        threat_names = _extract_threat_names(page_text) if has_report else []

        if has_report:
            result["hit"] = True
            has_high_threat = any(
                kw in " ".join(threat_names).lower() for kw in _HIGH_CONFIDENCE_THREATS
            )
            result["weight"] = 30 if has_high_threat else 20
            result["details"] = {
                "found": True,
                "threat_names": threat_names,
                "source": "scumware.org",
                "report_url": report_url,
            }
        else:
            result["details"] = {
                "found": False,
                "source": "scumware.org",
                "report_url": report_url,
            }
    except Exception as e:
        result["details"] = {"error": str(e)}

    return result