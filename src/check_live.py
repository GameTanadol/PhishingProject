"""
check_live.py - สคริปต์ตรวจสอบสถานะเว็บจริง (HTTP GET / curl) หลังรัน main.py
ใช้คัดกรองเฉพาะโดเมน/URL ที่ตอบ HTTP 200 OK มีข้อมูลขึ้นจริง และตัดหน้า 404 / Soft-404 / เว็บตายออก

วิธีใช้งาน:
    python check_live.py                          # ดึงไฟล์ data/results_*.json ล่าสุดมาเช็กอัตโนมัติ
    python check_live.py data/results_xxx.json    # ระบุไฟล์ JSON เอง
    python check_live.py data/ioc_xxx.csv         # ระบุไฟล์ IOC CSV เอง
    python check_live.py --use-curl               # ใช้คำสั่ง curl.exe ของเครื่องยิงเช็กจริง
    python check_live.py --allow-403              # เก็บเว็บที่ตอบ 403 (ติด WAF/Cloudflare) ไว้ด้วย
"""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import csv
from datetime import datetime, timezone
import glob
import json
import os
import re
import shutil
import subprocess
import sys
from typing import Any, Dict, List, Optional, Tuple

import requests

DEFAULT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "th-TH,th;q=0.9,en-US;q=0.8,en;q=0.7",
}

SOFT_404_MARKERS = (
    "404 not found",
    "error 404",
    "404 error",
    "404 -",
    "page not found",
    "site not found",
    "file not found",
    "domain not found",
    "deployment not found",
    "this page could not be found",
    "the requested url was not found",
    "there isn't a github pages site here",
    "project not found",
    "ไม่พบหน้าที่ต้องการ",
    "ไม่พบหน้านี้",
    "ขออภัย ไม่พบหน้า",
)

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_TAG_RE = re.compile(r"<[^>]+>")


def _extract_title(html: str) -> str:
    m = _TITLE_RE.search(html or "")
    if not m:
        return ""
    return re.sub(r"\s+", " ", m.group(1)).strip()


def _is_soft_404(html: str) -> bool:
    if not html:
        return False
    title_lc = _extract_title(html).lower()
    if any(marker in title_lc for marker in SOFT_404_MARKERS):
        return True
    visible = re.sub(r"\s+", " ", _TAG_RE.sub(" ", html)).strip().lower()
    if len(visible) < 800 and any(marker in visible for marker in SOFT_404_MARKERS):
        return True
    return False


def _probe_with_requests(
    url: str,
    timeout: float = 10.0,
    allow_403: bool = False,
) -> Dict[str, Any]:
    """ยิง HTTP GET ด้วย requests เพื่อเช็ก Status Code, ขนาดข้อมูล และ Soft-404"""
    try:
        with requests.Session() as sess:
            sess.headers.update(DEFAULT_HEADERS)
            resp = sess.get(url, timeout=timeout, allow_redirects=True)
            status = resp.status_code
            content = resp.content or b""
            body_bytes = len(content)
            text_sample = resp.text[:50000] if resp.text else ""
            final_url = resp.url

            if status == 404 or status == 410:
                return {
                    "url": url,
                    "final_url": final_url,
                    "http_status": status,
                    "content_bytes": body_bytes,
                    "is_live": False,
                    "reason": f"HTTP {status} (Not Found)",
                }

            if 200 <= status < 300:
                if body_bytes == 0:
                    return {
                        "url": url,
                        "final_url": final_url,
                        "http_status": status,
                        "content_bytes": 0,
                        "is_live": False,
                        "reason": "HTTP 200 แต่ไม่มีข้อมูลตอบกลับ (0 bytes)",
                    }
                if _is_soft_404(text_sample):
                    return {
                        "url": url,
                        "final_url": final_url,
                        "http_status": status,
                        "content_bytes": body_bytes,
                        "is_live": False,
                        "reason": "Soft-404 (ตอบ 200 แต่หน้าเว็บแจ้งไม่พบข้อมูล)",
                    }
                return {
                    "url": url,
                    "final_url": final_url,
                    "http_status": status,
                    "content_bytes": body_bytes,
                    "is_live": True,
                    "reason": "OK (มีข้อมูลขึ้นจริง)",
                }

            if allow_403 and status in (401, 403, 429):
                return {
                    "url": url,
                    "final_url": final_url,
                    "http_status": status,
                    "content_bytes": body_bytes,
                    "is_live": True,
                    "reason": f"HTTP {status} (เก็บไว้ตามตัวเลือก --allow-403)",
                }

            return {
                "url": url,
                "final_url": final_url,
                "http_status": status,
                "content_bytes": body_bytes,
                "is_live": False,
                "reason": f"HTTP {status}",
            }
    except requests.exceptions.Timeout:
        return {
            "url": url,
            "final_url": "",
            "http_status": None,
            "content_bytes": 0,
            "is_live": False,
            "reason": "Timeout (เชื่อมต่อไม่ทันเวลา)",
        }
    except requests.exceptions.SSLError:
        return {
            "url": url,
            "final_url": "",
            "http_status": None,
            "content_bytes": 0,
            "is_live": False,
            "reason": "SSL Error",
        }
    except Exception as e:
        return {
            "url": url,
            "final_url": "",
            "http_status": None,
            "content_bytes": 0,
            "is_live": False,
            "reason": f"Connection Error ({type(e).__name__})",
        }


def _probe_with_curl(
    url: str,
    timeout: float = 10.0,
    allow_403: bool = False,
) -> Dict[str, Any]:
    """ยิง HTTP GET ด้วยคำสั่ง curl ของระบบจริง (Windows/Linux/macOS)"""
    curl_bin = shutil.which("curl.exe") or shutil.which("curl")
    if not curl_bin:
        return _probe_with_requests(url, timeout=timeout, allow_403=allow_403)

    null_sink = "NUL" if os.name == "nt" else "/dev/null"
    cmd = [
        curl_bin,
        "-sS",
        "-L",
        "--max-time",
        str(int(timeout)),
        "-A",
        DEFAULT_HEADERS["User-Agent"],
        "-o",
        null_sink,
        "-w",
        "%{http_code}|%{size_download}|%{url_effective}",
        url,
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout + 3,
        )
        out = (proc.stdout or "").strip()
        parts = out.split("|", 2)
        if len(parts) == 3 and parts[0].isdigit():
            status = int(parts[0])
            size_bytes = int(float(parts[1])) if parts[1] else 0
            final_url = parts[2].strip()
            if status == 0:
                return {
                    "url": url,
                    "final_url": "",
                    "http_status": None,
                    "content_bytes": 0,
                    "is_live": False,
                    "reason": "curl เชื่อมต่อไม่ได้ (HTTP 000)",
                }
            is_live = (200 <= status < 300 and size_bytes > 0) or (
                allow_403 and status in (401, 403, 429)
            )
            reason = (
                "OK (curl ตอบ 200 มีข้อมูล)"
                if 200 <= status < 300 and size_bytes > 0
                else f"HTTP {status}"
            )
            return {
                "url": url,
                "final_url": final_url,
                "http_status": status,
                "content_bytes": size_bytes,
                "is_live": is_live,
                "reason": reason,
            }
        err_msg = (proc.stderr or "").strip().splitlines()[:1]
        return {
            "url": url,
            "final_url": "",
            "http_status": None,
            "content_bytes": 0,
            "is_live": False,
            "reason": err_msg[0] if err_msg else "curl failed",
        }
    except Exception as e:
        return {
            "url": url,
            "final_url": "",
            "http_status": None,
            "content_bytes": 0,
            "is_live": False,
            "reason": f"curl error ({type(e).__name__})",
        }


def _find_latest_results_file(data_dir: str = "data") -> Optional[str]:
    files = glob.glob(os.path.join(data_dir, "results_*.json"))
    if not files:
        return None
    return max(files, key=os.path.getmtime)


def _check_batch(
    urls: List[str],
    use_curl: bool = False,
    timeout: float = 10.0,
    allow_403: bool = False,
    workers: int = 8,
) -> Dict[str, Dict[str, Any]]:
    probe_fn = _probe_with_curl if use_curl else _probe_with_requests
    unique_urls = list(dict.fromkeys(u for u in urls if u))
    results: Dict[str, Dict[str, Any]] = {}

    with ThreadPoolExecutor(max_workers=min(workers, max(1, len(unique_urls)))) as ex:
        future_map = {
            ex.submit(probe_fn, u, timeout, allow_403): u for u in unique_urls
        }
        for future in as_completed(future_map):
            u = future_map[future]
            try:
                results[u] = future.result()
            except Exception as e:
                results[u] = {
                    "url": u,
                    "final_url": "",
                    "http_status": None,
                    "content_bytes": 0,
                    "is_live": False,
                    "reason": str(e),
                }
    return results


def _process_results_json(
    input_path: str,
    use_curl: bool,
    timeout: float,
    allow_403: bool,
) -> None:
    with open(input_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    candidates = data.get("candidates") or []
    urls_to_check = [
        f"https://{c.get('domain', '').strip()}/"
        for c in candidates
        if isinstance(c, dict) and c.get("domain")
    ]

    mode_label = "curl.exe" if use_curl else "HTTP GET (requests + Soft-404 check)"
    print(f"🔎 กำลังเช็กสถานะเว็บจริง {len(urls_to_check)} รายการจาก: {input_path}")
    print(f"⚙️  โหมดตรวจสอบ: {mode_label}")
    print("-" * 65)

    probe_map = _check_batch(
        urls_to_check,
        use_curl=use_curl,
        timeout=timeout,
        allow_403=allow_403,
    )

    live_candidates: List[Dict[str, Any]] = []
    removed_candidates: List[Dict[str, Any]] = []
    csv_rows: List[Dict[str, Any]] = []

    for c in candidates:
        domain = str(c.get("domain") or "").strip()
        url = f"https://{domain}/"
        probe = probe_map.get(url, {})
        status = probe.get("http_status")
        is_live = bool(probe.get("is_live", False))
        reason = probe.get("reason", "")
        size_b = probe.get("content_bytes", 0)

        status_txt = str(status) if status is not None else "ERR"
        if is_live:
            print(f"  ✅ [{status_txt}] {url} ({size_b:,} bytes) -> เก็บไว้")
            c_copy = dict(c)
            c_copy["live_check"] = probe
            live_candidates.append(c_copy)
        else:
            print(f"  ❌ [{status_txt}] {url} ({reason}) -> ตัดออก")
            removed_candidates.append(
                {
                    "domain": domain,
                    "url": url,
                    "http_status": status,
                    "reason": reason,
                }
            )

        csv_rows.append(
            {
                "domain": domain,
                "url": url,
                "http_status": status_txt,
                "content_bytes": size_b,
                "final_url": probe.get("final_url", ""),
                "verdict": c.get("label", ""),
                "score": c.get("score", 0),
                "is_live": "YES" if is_live else "NO",
                "reason": reason,
            }
        )

    out_dir = os.path.dirname(input_path) or "data"
    stem = os.path.splitext(os.path.basename(input_path))[0]
    live_json_path = os.path.join(out_dir, f"live_{stem}.json")
    live_csv_path = os.path.join(out_dir, f"live_{stem}.csv")

    cleaned_data = dict(data)
    cleaned_data["candidates"] = live_candidates
    cleaned_data.setdefault("meta", {})["live_check_summary"] = {
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "mode": mode_label,
        "input_count": len(candidates),
        "live_kept": len(live_candidates),
        "removed_404_or_dead": len(removed_candidates),
        "removed_items": removed_candidates,
    }

    with open(live_json_path, "w", encoding="utf-8") as f:
        json.dump(cleaned_data, f, ensure_ascii=False, indent=2)

    with open(live_csv_path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "domain",
                "url",
                "http_status",
                "content_bytes",
                "final_url",
                "verdict",
                "score",
                "is_live",
                "reason",
            ],
        )
        writer.writeheader()
        for row in csv_rows:
            if row["is_live"] == "YES":
                writer.writerow(row)

    print("-" * 65)
    print(f"📊 สรุป: ทั้งหมด {len(candidates)} | ✅ ใช้งานได้ (200): {len(live_candidates)} | ❌ ตัดออก (404/เข้าไม่ได้): {len(removed_candidates)}")
    print(f"💾 บันทึก JSON ที่ตัด 404 แล้ว: {live_json_path}")
    print(f"📄 บันทึก CSV ที่ตัด 404 แล้ว: {live_csv_path}")


def _process_ioc_csv(
    input_path: str,
    use_curl: bool,
    timeout: float,
    allow_403: bool,
) -> None:
    with open(input_path, "r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        rows = list(reader)
        fieldnames = list(reader.fieldnames or [])

    urls_to_check: List[str] = []
    row_target_url: List[Optional[str]] = []
    for row in rows:
        ioc_type = (row.get("type") or "").strip().lower()
        ind = (row.get("indicator") or "").strip()
        if ioc_type == "url" and ind:
            urls_to_check.append(ind)
            row_target_url.append(ind)
        elif ioc_type == "domain" and ind:
            u = f"https://{ind}/"
            urls_to_check.append(u)
            row_target_url.append(u)
        else:
            row_target_url.append(None)

    mode_label = "curl.exe" if use_curl else "HTTP GET (requests + Soft-404 check)"
    print(f"🔎 กำลังเช็กสถานะ IOC {len(urls_to_check)} รายการจาก: {input_path}")
    print(f"⚙️  โหมดตรวจสอบ: {mode_label}")
    print("-" * 65)

    probe_map = _check_batch(
        urls_to_check,
        use_curl=use_curl,
        timeout=timeout,
        allow_403=allow_403,
    )

    if "live_http_status" not in fieldnames:
        fieldnames.append("live_http_status")
    if "live_reason" not in fieldnames:
        fieldnames.append("live_reason")

    kept_rows: List[Dict[str, Any]] = []
    removed_count = 0

    for row, target_url in zip(rows, row_target_url):
        if target_url is None:
            row["live_http_status"] = "-"
            row["live_reason"] = "non-http IOC"
            kept_rows.append(row)
            continue

        probe = probe_map.get(target_url, {})
        status = probe.get("http_status")
        status_txt = str(status) if status is not None else "ERR"
        reason = probe.get("reason", "")

        if probe.get("is_live"):
            print(f"  ✅ [{status_txt}] {target_url} -> เก็บไว้")
            row["live_http_status"] = status_txt
            row["live_reason"] = reason
            kept_rows.append(row)
        else:
            print(f"  ❌ [{status_txt}] {target_url} ({reason}) -> ตัดออก")
            removed_count += 1

    out_dir = os.path.dirname(input_path) or "data"
    stem = os.path.splitext(os.path.basename(input_path))[0]
    out_csv_path = os.path.join(out_dir, f"live_{stem}.csv")

    with open(out_csv_path, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in kept_rows:
            writer.writerow(r)

    print("-" * 65)
    print(f"📊 สรุป IOC: เก็บไว้ {len(kept_rows)} แถว | ❌ ตัดออก (404/เข้าไม่ได้): {removed_count} แถว")
    print(f"📄 บันทึกไฟล์ IOC ที่คลีนแล้ว: {out_csv_path}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="เช็ก HTTP GET / curl หลังรันสแกน เพื่อเก็บเฉพาะเว็บที่ตอบ 200 และตัด 404 ทิ้ง"
    )
    parser.add_argument(
        "input_file",
        nargs="?",
        help="พาธไฟล์ results_*.json หรือ ioc_*.csv (ถ้าไม่ใส่จะเลือก results_*.json ล่าสุดใน data/)",
    )
    parser.add_argument(
        "--use-curl",
        action="store_true",
        help="ใช้คำสั่ง curl.exe ของเครื่องยิงเช็กแทน Python requests",
    )
    parser.add_argument(
        "--allow-403",
        action="store_true",
        help="เก็บเว็บที่ตอบ 401/403/429 (ติด WAF/Cloudflare) ไว้ด้วย",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="Timeout ต่อเว็บ (วินาที) ค่าเริ่มต้น 10",
    )
    args = parser.parse_args()

    target = args.input_file or _find_latest_results_file("data")
    if not target or not os.path.exists(target):
        print("❌ ไม่พบไฟล์ในโฟลเดอร์ data/ — กรุณารัน python main.py ก่อน หรือระบุชื่อไฟล์ตรง ๆ")
        sys.exit(1)

    if target.lower().endswith(".csv"):
        _process_ioc_csv(target, use_curl=args.use_curl, timeout=args.timeout, allow_403=args.allow_403)
    else:
        _process_results_json(target, use_curl=args.use_curl, timeout=args.timeout, allow_403=args.allow_403)


if __name__ == "__main__":
    main()