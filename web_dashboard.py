"""
web_dashboard.py (v3 SOC Command Center) - หน้าเว็บ SOC Dashboard ระดับมืออาชีพ (ไม่ต้องลงไลบรารีเพิ่ม)
ฟีเจอร์ครบจบในหน้าเดียว:
- พิมพ์ชื่อเว็บสแกนใหม่, กดปุ่ม Quick-Scan แบรนด์ไทย หรือกดสแกน Batch (targets.txt) จากหน้าเว็บได้ทันที
- กราฟสรุปผลแบบ SVG (Donut สัดส่วนความเสี่ยง + Bar Chart แหล่งที่ตรวจพบ + สถานะ HTTP) ทำงานได้แม้ไม่มีเน็ต
- คลิกที่แถวโดเมนใดก็ได้เพื่อเปิด Forensic Inspector Drawer ดู score_breakdown, รายละเอียด 11 Providers, SSL, ML และรูป Screenshot
- ดาวน์โหลดไฟล์ IOC CSV / Blocklist TXT / JSON เต็ม หรือพิมพ์เป็น PDF ได้จากปุ่มด้านบน
- ค้นหาประวัติ, ลบประวัติรายไฟล์, เปลี่ยนธีมสี (Cyber Neon / Emerald Matrix / Light Projector) และแจ้งเตือนแบบ Toast

วิธีรัน:
    python web_dashboard.py
"""

import base64
from datetime import datetime, timezone
import glob
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
import urllib.error
from urllib.parse import parse_qs, urlparse
import urllib.request
import webbrowser

HOST = "127.0.0.1"
PORT = 8080
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
WHITELIST_PATH = os.path.join(BASE_DIR, "whitelist.txt")
_WHITELIST_LOCK = threading.Lock()
_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_SOFT_404_HINTS = (
    "404 not found", "error 404", "404 error", "page not found",
    "site not found", "domain not found", "deployment not found",
    "this page could not be found", "the requested url was not found",
    "ไม่พบหน้าที่ต้องการ", "ไม่พบหน้านี้", "ขออภัย ไม่พบหน้า",
)

_JOB_LOCK = threading.Lock()
_JOB_STATE: Dict[str, Any] = {
    "running": False,
    "task_type": "",
    "target": "",
    "started_at": "",
    "finished_at": "",
    "exit_code": None,
    "logs": [],
}


def _find_script(name: str) -> Optional[str]:
    for candidate in (
        os.path.join(BASE_DIR, name),
        os.path.join(BASE_DIR, "src", name),
    ):
        if os.path.exists(candidate):
            return candidate
    return None


def _safe_data_path(filename: str) -> Optional[str]:
    clean = os.path.basename(filename or "")
    if not clean or clean in (".", ".."):
        return None
    full = os.path.abspath(os.path.join(DATA_DIR, clean))
    if not full.startswith(os.path.abspath(DATA_DIR)):
        return None
    return full if os.path.exists(full) else None


def _delete_report_and_companions(filename: str) -> List[str]:
    """ลบไฟล์ผลลัพธ์ JSON ใน data/ พร้อมไฟล์คู่กัน (เช่น .csv / _blocklist.txt / ioc_new_*.txt)"""
    fpath = _safe_data_path(filename)
    if not fpath:
        return []

    deleted: List[str] = []
    companion_paths: List[str] = []

    try:
        with open(fpath, "r", encoding="utf-8") as f:
            data = json.load(f)
        ioc_exports = (data.get("meta") or {}).get("ioc_exports") or {}
        if isinstance(ioc_exports, dict):
            for p in ioc_exports.values():
                if isinstance(p, str) and p.strip():
                    comp = _safe_data_path(os.path.basename(p))
                    if comp and comp != fpath:
                        companion_paths.append(comp)
    except Exception:
        pass

    stem = os.path.splitext(os.path.basename(fpath))[0]
    if stem.startswith("live_"):
        csv_comp = _safe_data_path(f"{stem}.csv")
        if csv_comp and csv_comp != fpath:
            companion_paths.append(csv_comp)

    for target in [fpath] + list(dict.fromkeys(companion_paths)):
        try:
            if os.path.exists(target):
                os.remove(target)
                deleted.append(os.path.basename(target))
        except Exception:
            pass

    return deleted


def _list_reports() -> List[Dict[str, Any]]:
    os.makedirs(DATA_DIR, exist_ok=True)
    files = glob.glob(os.path.join(DATA_DIR, "results_*.json")) + glob.glob(
        os.path.join(DATA_DIR, "live_results_*.json")
    )
    files.sort(key=os.path.getmtime, reverse=True)
    out: List[Dict[str, Any]] = []
    for path in files:
        fname = os.path.basename(path)
        mtime = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(os.path.getmtime(path)))
        brand = fname
        phish = 0
        susp = 0
        benign = 0
        total_iocs = 0
        is_live_filtered = fname.startswith("live_")
        try:
            with open(path, "r", encoding="utf-8") as f:
                d = json.load(f)
            brand = str(d.get("brand") or fname)
            s = (d.get("meta") or {}).get("summary") or {}
            cands = d.get("candidates") or []
            phish = s.get("phishing", sum(1 for c in cands if str(c.get("label", "")).lower() == "phishing"))
            susp = s.get("suspicious", sum(1 for c in cands if str(c.get("label", "")).lower() == "suspicious"))
            benign = s.get("benign", sum(1 for c in cands if str(c.get("label", "")).lower() == "benign"))
            total_iocs = ((d.get("iocs") or {}).get("summary") or {}).get("total_iocs", 0)
        except Exception:
            pass
        out.append(
            {
                "filename": fname,
                "brand": brand,
                "mtime": mtime,
                "phishing": phish,
                "suspicious": susp,
                "benign": benign,
                "total_iocs": total_iocs,
                "is_live_filtered": is_live_filtered,
            }
        )
    return out


def _encode_shot(path: str) -> Optional[str]:
    if not path:
        return None
    full = path if os.path.isabs(path) else os.path.join(BASE_DIR, path)
    if not os.path.exists(full):
        return None
    try:
        with open(full, "rb") as f:
            b64 = base64.b64encode(f.read()).decode("ascii")
        return f"data:image/png;base64,{b64}"
    except Exception:
        return None


def _run_background_cmd(cmd: List[str], task_type: str, target: str) -> bool:
    with _JOB_LOCK:
        if _JOB_STATE["running"]:
            return False
        _JOB_STATE.update(
            {
                "running": True,
                "task_type": task_type,
                "target": target,
                "started_at": time.strftime("%H:%M:%S"),
                "finished_at": "",
                "exit_code": None,
                "logs": [f"$ {' '.join(cmd)}"],
            }
        )

    def _worker() -> None:
        env = dict(os.environ)
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        try:
            proc = subprocess.Popen(
                cmd,
                cwd=BASE_DIR,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                env=env,
            )
            assert proc.stdout is not None
            for line in proc.stdout:
                with _JOB_LOCK:
                    _JOB_STATE["logs"].append(line.rstrip("\r\n"))
                    if len(_JOB_STATE["logs"]) > 450:
                        _JOB_STATE["logs"] = _JOB_STATE["logs"][-450:]
            rc = proc.wait()
            with _JOB_LOCK:
                _JOB_STATE["exit_code"] = rc
                _JOB_STATE["finished_at"] = time.strftime("%H:%M:%S")
                _JOB_STATE["running"] = False
        except Exception as e:
            with _JOB_LOCK:
                _JOB_STATE["logs"].append(f"[ERROR] {e}")
                _JOB_STATE["exit_code"] = 1
                _JOB_STATE["finished_at"] = time.strftime("%H:%M:%S")
                _JOB_STATE["running"] = False

    threading.Thread(target=_worker, daemon=True).start()
    return True


def _normalize_domain_input(raw: str) -> str:
    s = (raw or "").strip().lower()
    if not s:
        return ""
    s = s.replace("[.]", ".")
    if "://" in s:
        s = (urlparse(s).hostname or "").lower()
    else:
        s = s.split("/", 1)[0].split(":", 1)[0].strip()
    s = s.rstrip(".")
    if s.startswith("www."):
        s = s[4:]
    return s


def _read_whitelist() -> List[str]:
    with _WHITELIST_LOCK:
        if not os.path.isfile(WHITELIST_PATH):
            return []
        seen: List[str] = []
        try:
            with open(WHITELIST_PATH, "r", encoding="utf-8") as f:
                for line in f:
                    d = _normalize_domain_input(line.split("#", 1)[0])
                    if d and d not in seen:
                        seen.append(d)
        except Exception:
            return []
        return sorted(seen)


def _write_whitelist(domains: List[str]) -> None:
    clean = sorted({d for d in (_normalize_domain_input(x) for x in domains) if d})
    header = (
        "# Phishing Detection System - Whitelist Domains\n"
        "# โดเมนในไฟล์นี้จะถูกข้ามอัตโนมัติเวลาสแกนใน main.py (1 โดเมนต่อ 1 บรรทัด)\n"
    )
    with open(WHITELIST_PATH, "w", encoding="utf-8") as f:
        f.write(header)
        for d in clean:
            f.write(d + "\n")


def _update_whitelist(domain: str, action: str) -> Tuple[bool, str, List[str]]:
    d = _normalize_domain_input(domain)
    if not d or not _DOMAIN_RE.match(d) or len(d) > 253:
        return False, "รูปแบบชื่อโดเมนไม่ถูกต้อง", _read_whitelist()
    with _WHITELIST_LOCK:
        current: List[str] = []
        if os.path.isfile(WHITELIST_PATH):
            try:
                with open(WHITELIST_PATH, "r", encoding="utf-8") as f:
                    for line in f:
                        item = _normalize_domain_input(line.split("#", 1)[0])
                        if item and item not in current:
                            current.append(item)
            except Exception:
                pass
        if action == "remove":
            if d in current:
                current.remove(d)
                _write_whitelist(current)
                return True, f"นำ {d} ออกจาก whitelist.txt แล้ว", sorted(current)
            return True, f"{d} ไม่ได้อยู่ใน whitelist.txt", sorted(current)
        if d not in current:
            current.append(d)
            _write_whitelist(current)
            return True, f"เพิ่ม {d} เข้า whitelist.txt เรียบร้อยแล้ว", sorted(current)
        return True, f"{d} อยู่ใน whitelist.txt อยู่แล้ว", sorted(current)


class _RedirectRecorder(urllib.request.HTTPRedirectHandler):
    def __init__(self, chain: List[Dict[str, Any]]) -> None:
        super().__init__()
        self._chain = chain

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if len(self._chain) >= 6:
            return None
        self._chain.append({
            "status": int(code),
            "from": req.full_url,
            "to": newurl,
        })
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _probe_single_domain(domain_raw: str, timeout: float = 10.0) -> Dict[str, Any]:
    d = _normalize_domain_input(domain_raw)
    if not d or not _DOMAIN_RE.match(d) or len(d) > 253:
        return {"ok": False, "error": "รูปแบบชื่อโดเมนไม่ถูกต้อง"}

    resolved_ip = None
    try:
        resolved_ip = socket.gethostbyname(d)
    except Exception:
        resolved_ip = None

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    ua = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    )
    last_err = ""
    ssl_fallback = False

    for scheme in ("https", "http"):
        url = f"{scheme}://{d}/"
        chain: List[Dict[str, Any]] = []
        opener = urllib.request.build_opener(
            _RedirectRecorder(chain),
            urllib.request.HTTPSHandler(context=ctx),
        )
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": ua,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "th-TH,th;q=0.9,en;q=0.8",
            },
            method="GET",
        )
        t0 = time.perf_counter()
        status_code: Optional[int] = None
        reason = ""
        final_url = url
        headers_dict: Dict[str, str] = {}
        body_sample = ""
        try:
            with opener.open(req, timeout=timeout) as resp:
                status_code = int(resp.getcode() or 200)
                reason = str(getattr(resp, "reason", "") or "")
                final_url = resp.geturl() or url
                headers_dict = {k: v for k, v in resp.headers.items()}
                raw_bytes = resp.read(65536)
                body_sample = raw_bytes.decode("utf-8", errors="ignore")
        except urllib.error.HTTPError as he:
            status_code = int(he.code)
            reason = str(he.reason or "")
            final_url = he.geturl() or url
            if he.headers:
                headers_dict = {k: v for k, v in he.headers.items()}
            try:
                body_sample = he.read(32768).decode("utf-8", errors="ignore")
            except Exception:
                body_sample = ""
        except Exception as e:
            last_err = str(e)
            if scheme == "https":
                ssl_fallback = True
                continue
            elapsed_ms = int((time.perf_counter() - t0) * 1000)
            return {
                "ok": True,
                "domain": d,
                "resolved_ip": resolved_ip,
                "status_code": None,
                "http_class": "ERR",
                "reason": last_err[:160],
                "final_url": url,
                "redirect_chain": chain,
                "elapsed_ms": elapsed_ms,
                "title": "",
                "is_soft_404": False,
                "headers": {},
                "ssl_fallback": ssl_fallback,
                "curl_cmd": f'curl -iL --max-time 10 "https://{d}/"',
                "probed_at": datetime.now(timezone.utc).isoformat(),
            }

        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        m_title = _TITLE_RE.search(body_sample)
        title = re.sub(r"\s+", " ", m_title.group(1)).strip()[:140] if m_title else ""
        low_body = (title + " " + body_sample[:8000]).lower()
        is_soft_404 = bool(
            status_code == 200 and any(h in low_body for h in _SOFT_404_HINTS)
        )
        http_class = f"{status_code // 100}xx" if status_code and 100 <= status_code <= 599 else "ERR"
        return {
            "ok": True,
            "domain": d,
            "resolved_ip": resolved_ip,
            "status_code": status_code,
            "http_class": http_class,
            "reason": reason,
            "final_url": final_url,
            "redirect_chain": chain,
            "elapsed_ms": elapsed_ms,
            "title": title,
            "is_soft_404": is_soft_404,
            "headers": headers_dict,
            "ssl_fallback": ssl_fallback,
            "curl_cmd": f'curl -iL --max-time 10 "{scheme}://{d}/"',
            "probed_at": datetime.now(timezone.utc).isoformat(),
        }

    return {"ok": False, "error": last_err or "ไม่สามารถเชื่อมต่อโดเมนได้"}


HTML_PAGE = r"""<!DOCTYPE html>
<html lang="th" data-theme="sage" data-mode="light">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>SOC Phishing & IOC Command Center</title>
<style>
  :root, [data-theme="sage"] {
    --bg: #E6E6E6;
    --bg-g1: rgba(186, 200, 177, 0.45);
    --bg-g2: rgba(123, 150, 105, 0.18);
    --bg-g3: rgba(108, 132, 128, 0.16);
    --aside: #404E3B;
    --panel: #F6F7F5;
    --panel2: #E8EEE5;
    --border: #BAC8B1;
    --text: #2F3A2B;
    --muted: #5A6F6B;
    --accent: #7B9669;
    --accent2: #6C8480;
    --red: #C0392B;
    --amber: #B7791F;
    --green: #4F7942;
    --cyan: #6C8480;
    --pink: #9D5C63;
  }
  [data-theme="sage"] aside {
    color: #E6E6E6;
    border-right: 1px solid rgba(186, 200, 177, 0.25);
  }
  [data-theme="sage"] .logo {
    background: linear-gradient(90deg, #E6E6E6, #BAC8B1);
    -webkit-background-clip: text; -webkit-text-fill-color: transparent;
  }
  [data-theme="sage"] .scan-box {
    background: rgba(230, 230, 230, 0.08);
    border: 1px solid rgba(186, 200, 177, 0.28);
  }
  [data-theme="sage"] .scan-box label { color: #BAC8B1; }
  [data-theme="sage"] aside input[type="text"] {
    background: rgba(255, 255, 255, 0.10);
    border-color: rgba(186, 200, 177, 0.32);
    color: #F6F7F5;
  }
  [data-theme="sage"] aside input[type="text"]::placeholder { color: #BAC8B1; opacity: 0.8; }
  [data-theme="sage"] .q-chip {
    background: rgba(186, 200, 177, 0.18);
    border-color: rgba(186, 200, 177, 0.42);
    color: #E6E6E6;
  }
  [data-theme="sage"] .q-chip:hover { background: #7B9669; color: #fff; }
  [data-theme="sage"] .hist-head { color: #BAC8B1; }
  [data-theme="sage"] aside button:not(.theme-dot):not(.primary):not(.batch-btn) {
    background: rgba(230, 230, 230, 0.12);
    border-color: rgba(186, 200, 177, 0.30);
    color: #E6E6E6;
  }
  [data-theme="sage"] .hist-item {
    background: rgba(230, 230, 230, 0.07);
    border-color: rgba(186, 200, 177, 0.20);
    color: #E6E6E6;
  }
  [data-theme="sage"] .hist-item:hover {
    background: rgba(123, 150, 105, 0.26);
    border-color: #BAC8B1;
  }
  [data-theme="sage"] .hist-item.active {
    background: linear-gradient(135deg, rgba(123, 150, 105, 0.45), rgba(108, 132, 128, 0.40));
    border-color: #E6E6E6;
  }
  [data-theme="sage"] .hist-meta { color: #BAC8B1; }
  [data-theme="sage"] .pill-live {
    background: rgba(186, 200, 177, 0.25); border-color: #BAC8B1; color: #F6F7F5;
  }
  [data-theme="sage"] button.primary {
    background: linear-gradient(135deg, #7B9669, #6C8480);
    border-color: #BAC8B1; color: #fff;
    box-shadow: 0 4px 14px rgba(64, 78, 59, 0.30);
  }
  [data-theme="sage"] button.batch-btn {
    background: linear-gradient(135deg, #6C8480, #404E3B);
    border-color: rgba(186, 200, 177, 0.5); color: #fff;
  }
  [data-theme="sage"] button.success {
    background: linear-gradient(135deg, #404E3B, #7B9669);
    border-color: #7B9669; color: #fff;
  }
  [data-theme="sage"] button.filter-btn.active {
    background: linear-gradient(135deg, #404E3B, #7B9669); color: #fff;
  }
  [data-theme="sage"] .k1::before { background: linear-gradient(90deg, #404E3B, #7B9669); }
  [data-theme="sage"] .k2::before { background: linear-gradient(90deg, #C0392B, #D96B5F); }
  [data-theme="sage"] .k3::before { background: linear-gradient(90deg, #B7791F, #D4A14A); }
  [data-theme="sage"] .k4::before { background: linear-gradient(90deg, #7B9669, #BAC8B1); }
  [data-theme="sage"] .k5::before { background: linear-gradient(90deg, #6C8480, #7B9669); }
  [data-theme="sage"] .drawer { background: #F6F7F5; color: #2F3A2B; }
  [data-theme="sage"] .toast { background: #404E3B; color: #E6E6E6; border-color: #BAC8B1; }
  [data-theme="sage"] .log-box { background: #2B3527; color: #E6E6E6; border-color: #7B9669; }
  [data-theme="sage"] .log-head { color: #BAC8B1; }
  [data-theme="sage"] tbody tr:hover td { background: rgba(186, 200, 177, 0.25); }
  [data-theme="sage"] th { background: rgba(186, 200, 177, 0.30); color: #404E3B; }
  /* แบบ 2: Nordic Ocean Slate (#5289AD, #243C4C, #ACBCBF, #F4FCFB, #698696) */
  [data-theme="ocean"] {
    --bg: #EBF4F5;
    --bg-g1: rgba(82, 137, 173, 0.22);
    --bg-g2: rgba(172, 188, 191, 0.38);
    --bg-g3: rgba(105, 134, 150, 0.16);
    --aside: #243C4C;
    --panel: #F4FCFB;
    --panel2: #E4EFF1;
    --border: #ACBCBF;
    --text: #1E3240;
    --muted: #526D7C;
    --accent: #5289AD;
    --accent2: #698696;
    --red: #C83E4D;
    --amber: #C98A1C;
    --green: #2B8A6E;
    --cyan: #5289AD;
    --pink: #7B6B9E;
  }
  [data-theme="ocean"] aside { color: #F4FCFB; border-right: 1px solid rgba(172,188,191,0.28); }
  [data-theme="ocean"] .logo { background: linear-gradient(90deg, #F4FCFB, #ACBCBF, #7BB6DC); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
  [data-theme="ocean"] .scan-box { background: rgba(244,252,251,0.08); border-color: rgba(172,188,191,0.32); }
  [data-theme="ocean"] .scan-box label, [data-theme="ocean"] .hist-head, [data-theme="ocean"] .hist-meta { color: #ACBCBF; }
  [data-theme="ocean"] aside input[type="text"] { background: rgba(244,252,251,0.11); border-color: rgba(172,188,191,0.35); color: #F4FCFB; }
  [data-theme="ocean"] aside input[type="text"]::placeholder { color: #ACBCBF; opacity: 0.82; }
  [data-theme="ocean"] .q-chip { background: rgba(82,137,173,0.25); border-color: rgba(172,188,191,0.45); color: #F4FCFB; }
  [data-theme="ocean"] .q-chip:hover { background: #5289AD; color: #fff; border-color: #F4FCFB; }
  [data-theme="ocean"] aside button:not(.theme-dot):not(.primary):not(.batch-btn) { background: rgba(244,252,251,0.12); border-color: rgba(172,188,191,0.32); color: #F4FCFB; }
  [data-theme="ocean"] .hist-item { background: rgba(244,252,251,0.07); border-color: rgba(172,188,191,0.22); color: #F4FCFB; }
  [data-theme="ocean"] .hist-item:hover { background: rgba(82,137,173,0.28); border-color: #ACBCBF; }
  [data-theme="ocean"] .hist-item.active { background: linear-gradient(135deg, rgba(82,137,173,0.62), rgba(105,134,150,0.45)); border-color: #F4FCFB; }
  [data-theme="ocean"] .pill-live { background: rgba(172,188,191,0.25); border-color: #ACBCBF; color: #F4FCFB; }
  [data-theme="ocean"] button.primary { background: linear-gradient(135deg, #5289AD, #3B6E90); border-color: #ACBCBF; color: #fff; box-shadow: 0 4px 14px rgba(36,60,76,0.32); }
  [data-theme="ocean"] button.batch-btn { background: linear-gradient(135deg, #698696, #243C4C); border-color: #ACBCBF; color: #fff; }
  [data-theme="ocean"] button.success { background: linear-gradient(135deg, #243C4C, #5289AD); border-color: #5289AD; color: #fff; }
  [data-theme="ocean"] button.filter-btn.active, [data-theme="ocean"] .http-pill-btn.active { background: linear-gradient(135deg, #243C4C, #5289AD); color: #fff; }
  [data-theme="ocean"] .k1::before { background: linear-gradient(90deg, #243C4C, #5289AD); }
  [data-theme="ocean"] .k2::before { background: linear-gradient(90deg, #C83E4D, #E26D7A); }
  [data-theme="ocean"] .k3::before { background: linear-gradient(90deg, #C98A1C, #E3B04B); }
  [data-theme="ocean"] .k4::before { background: linear-gradient(90deg, #2B8A6E, #698696); }
  [data-theme="ocean"] .k5::before { background: linear-gradient(90deg, #5289AD, #698696); }
  [data-theme="ocean"] th { background: rgba(172,188,191,0.32); color: #243C4C; }
  [data-theme="ocean"] tbody tr:hover td { background: rgba(82,137,173,0.10); }
  [data-theme="ocean"] .drawer { background: #F4FCFB; color: #1E3240; }
  [data-theme="ocean"] .toast { background: #243C4C; color: #F4FCFB; border-color: #5289AD; }
  [data-theme="ocean"] .log-box { background: #162631; color: #F4FCFB; border-color: #5289AD; }
  [data-theme="ocean"] .log-head { color: #ACBCBF; }
  /* แบบ 3: Terracotta Mocha (#EBEFEE, #CCB499, #C8906D, #BB6C43, #4A413C) */
  [data-theme="mocha"] {
    --bg: #EBEFEE;
    --bg-g1: rgba(204, 180, 153, 0.40);
    --bg-g2: rgba(200, 144, 109, 0.22);
    --bg-g3: rgba(187, 108, 67, 0.14);
    --aside: #4A413C;
    --panel: #FAF8F6;
    --panel2: #F1E9E0;
    --border: #CCB499;
    --text: #3B332F;
    --muted: #6E5F56;
    --accent: #BB6C43;
    --accent2: #C8906D;
    --red: #B9382C;
    --amber: #BB6C43;
    --green: #4E7A51;
    --cyan: #8C644C;
    --pink: #A85B46;
  }
  [data-theme="mocha"] aside { color: #EBEFEE; border-right: 1px solid rgba(204,180,153,0.28); }
  [data-theme="mocha"] .logo { background: linear-gradient(90deg, #EBEFEE, #CCB499, #C8906D); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
  [data-theme="mocha"] .scan-box { background: rgba(235,239,238,0.08); border-color: rgba(204,180,153,0.32); }
  [data-theme="mocha"] .scan-box label, [data-theme="mocha"] .hist-head, [data-theme="mocha"] .hist-meta { color: #CCB499; }
  [data-theme="mocha"] aside input[type="text"] { background: rgba(255,255,255,0.10); border-color: rgba(204,180,153,0.35); color: #FAF8F6; }
  [data-theme="mocha"] aside input[type="text"]::placeholder { color: #CCB499; opacity: 0.8; }
  [data-theme="mocha"] .q-chip { background: rgba(200,144,109,0.22); border-color: rgba(204,180,153,0.45); color: #EBEFEE; }
  [data-theme="mocha"] .q-chip:hover { background: #BB6C43; color: #fff; border-color: #BB6C43; }
  [data-theme="mocha"] aside button:not(.theme-dot):not(.primary):not(.batch-btn) { background: rgba(235,239,238,0.12); border-color: rgba(204,180,153,0.30); color: #EBEFEE; }
  [data-theme="mocha"] .hist-item { background: rgba(235,239,238,0.07); border-color: rgba(204,180,153,0.22); color: #EBEFEE; }
  [data-theme="mocha"] .hist-item.active { background: linear-gradient(135deg, rgba(187,108,67,0.60), rgba(200,144,109,0.42)); border-color: #CCB499; }
  [data-theme="mocha"] button.primary { background: linear-gradient(135deg, #BB6C43, #C8906D); border-color: #CCB499; color: #fff; }
  [data-theme="mocha"] button.batch-btn { background: linear-gradient(135deg, #6E5F56, #4A413C); border-color: #CCB499; color: #fff; }
  [data-theme="mocha"] button.success { background: linear-gradient(135deg, #4A413C, #BB6C43); border-color: #BB6C43; color: #fff; }
  [data-theme="mocha"] button.filter-btn.active, [data-theme="mocha"] .http-pill-btn.active { background: linear-gradient(135deg, #4A413C, #BB6C43); color: #fff; }
  [data-theme="mocha"] .k1::before { background: linear-gradient(90deg, #4A413C, #CCB499); }
  [data-theme="mocha"] .k2::before { background: linear-gradient(90deg, #B9382C, #BB6C43); }
  [data-theme="mocha"] .k3::before { background: linear-gradient(90deg, #BB6C43, #C8906D); }
  [data-theme="mocha"] .k4::before { background: linear-gradient(90deg, #4E7A51, #CCB499); }
  [data-theme="mocha"] .k5::before { background: linear-gradient(90deg, #C8906D, #BB6C43); }
  [data-theme="mocha"] th { background: rgba(204,180,153,0.32); color: #4A413C; }
  [data-theme="mocha"] .drawer { background: #FAF8F6; color: #3B332F; }
  [data-theme="mocha"] .toast { background: #4A413C; color: #EBEFEE; border-color: #CCB499; }

  /* แบบ 4: Royal Violet Gold (#341C67, #472F5B, #C4AEF4, #CCA4B4, #DCCE40) */
  [data-theme="violet"] {
    --bg: #241349;
    --bg-g1: rgba(196, 174, 244, 0.22);
    --bg-g2: rgba(220, 206, 64, 0.14);
    --bg-g3: rgba(204, 164, 180, 0.16);
    --aside: #341C67;
    --panel: rgba(71, 47, 91, 0.88);
    --panel2: rgba(52, 28, 103, 0.72);
    --border: rgba(196, 174, 244, 0.28);
    --text: #F6F2FF;
    --muted: #CCA4B4;
    --accent: #DCCE40;
    --accent2: #C4AEF4;
    --red: #FB7185;
    --amber: #DCCE40;
    --green: #6EE7B7;
    --cyan: #C4AEF4;
    --pink: #CCA4B4;
  }
  [data-theme="violet"] .logo { background: linear-gradient(90deg, #DCCE40, #C4AEF4, #CCA4B4); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
  [data-theme="violet"] .q-chip { background: rgba(196,174,244,0.16); border-color: rgba(196,174,244,0.42); color: #C4AEF4; }
  [data-theme="violet"] .q-chip:hover { background: #DCCE40; color: #341C67; border-color: #DCCE40; }
  [data-theme="violet"] button.primary { background: linear-gradient(135deg, #DCCE40, #C8B824); border-color: #F3E97A; color: #241349; font-weight: 800; }
  [data-theme="violet"] button.batch-btn { background: linear-gradient(135deg, #C4AEF4, #9E82E8); border-color: #C4AEF4; color: #241349; font-weight: 800; }
  [data-theme="violet"] button.success { background: linear-gradient(135deg, #DCCE40, #CCA4B4); border-color: #DCCE40; color: #241349; font-weight: 800; }
  [data-theme="violet"] button.filter-btn.active, [data-theme="violet"] .http-pill-btn.active { background: linear-gradient(135deg, #DCCE40, #C4AEF4); color: #241349; font-weight: 800; }
  [data-theme="violet"] .hist-item.active { background: linear-gradient(135deg, rgba(220,206,64,0.24), rgba(196,174,244,0.24)); border-color: #DCCE40; }
  [data-theme="violet"] .k1::before { background: linear-gradient(90deg, #C4AEF4, #CCA4B4); }
  [data-theme="violet"] .k2::before { background: linear-gradient(90deg, #FB7185, #CCA4B4); }
  [data-theme="violet"] .k3::before { background: linear-gradient(90deg, #DCCE40, #F3E97A); }
  [data-theme="violet"] .k4::before { background: linear-gradient(90deg, #6EE7B7, #C4AEF4); }
  [data-theme="violet"] .k5::before { background: linear-gradient(90deg, #DCCE40, #C4AEF4); }
  [data-theme="violet"] th { background: rgba(52,28,103,0.65); color: #C4AEF4; }
  [data-theme="violet"] .drawer { background: #341C67; color: #F6F2FF; }
  [data-theme="violet"] .toast { background: #341C67; color: #DCCE40; border-color: #DCCE40; }

  /* === สลับพื้นหลัง สว่าง (light) / มืด (dark) ใช้ได้กับทุกธีมสี === */
  [data-mode="dark"][data-theme="sage"] {
    --bg: #161C14;
    --bg-g1: rgba(123, 150, 105, 0.22);
    --bg-g2: rgba(108, 132, 128, 0.16);
    --bg-g3: rgba(64, 78, 59, 0.20);
    --aside: #242E21;
    --panel: rgba(33, 42, 30, 0.92);
    --panel2: rgba(48, 60, 44, 0.85);
    --border: rgba(186, 200, 177, 0.22);
    --text: #EEF2EC;
    --muted: #BAC8B1;
    --red: #FB7185;
    --amber: #FBBF24;
    --green: #86EFAC;
    --cyan: #94B8B2;
  }
  [data-mode="dark"][data-theme="sage"] .drawer { background: #1E271B; color: #EEF2EC; }
  [data-mode="dark"][data-theme="sage"] th { background: rgba(186, 200, 177, 0.12); color: #BAC8B1; }

  [data-mode="dark"][data-theme="ocean"] {
    --bg: #101B23;
    --bg-g1: rgba(82, 137, 173, 0.22);
    --bg-g2: rgba(105, 134, 150, 0.16);
    --bg-g3: rgba(36, 60, 76, 0.28);
    --aside: #1A2C38;
    --panel: rgba(26, 44, 56, 0.92);
    --panel2: rgba(36, 60, 76, 0.85);
    --border: rgba(172, 188, 191, 0.24);
    --text: #F4FCFB;
    --muted: #ACBCBF;
    --red: #FB7185;
    --amber: #FBBF24;
    --green: #6EE7B7;
    --cyan: #7BB6DC;
  }
  [data-mode="dark"][data-theme="ocean"] .drawer { background: #162631; color: #F4FCFB; }
  [data-mode="dark"][data-theme="ocean"] th { background: rgba(172, 188, 191, 0.12); color: #ACBCBF; }

  [data-mode="dark"][data-theme="mocha"] {
    --bg: #1A1614;
    --bg-g1: rgba(187, 108, 67, 0.20);
    --bg-g2: rgba(204, 180, 153, 0.12);
    --bg-g3: rgba(74, 65, 60, 0.22);
    --aside: #2A2421;
    --panel: rgba(40, 34, 31, 0.92);
    --panel2: rgba(58, 49, 44, 0.85);
    --border: rgba(204, 180, 153, 0.24);
    --text: #F5F1ED;
    --muted: #CCB499;
    --red: #FB7185;
    --amber: #F5B076;
    --green: #86EFAC;
    --cyan: #E2B89B;
  }
  [data-mode="dark"][data-theme="mocha"] .drawer { background: #241F1C; color: #F5F1ED; }
  [data-mode="dark"][data-theme="mocha"] th { background: rgba(204, 180, 153, 0.12); color: #CCB499; }

  [data-mode="light"][data-theme="violet"] {
    --bg: #F2EEFA;
    --bg-g1: rgba(196, 174, 244, 0.38);
    --bg-g2: rgba(220, 206, 64, 0.16);
    --bg-g3: rgba(204, 164, 180, 0.22);
    --aside: #341C67;
    --panel: #FFFFFF;
    --panel2: #F4EFFC;
    --border: #D4C5EE;
    --text: #27154C;
    --muted: #654F86;
    --accent: #5B35A6;
    --accent2: #8B6BC9;
    --red: #C81E4B;
    --amber: #A68B00;
    --green: #0F766E;
    --cyan: #5B35A6;
  }
  [data-mode="light"][data-theme="violet"] aside { color: #F6F2FF; }
  [data-mode="light"][data-theme="violet"] .scan-box { background: rgba(255,255,255,0.09); border-color: rgba(196,174,244,0.32); }
  [data-mode="light"][data-theme="violet"] .scan-box label { color: #DCCE40; }
  [data-mode="light"][data-theme="violet"] aside input[type="text"] { background: rgba(255,255,255,0.12); color: #fff; border-color: rgba(196,174,244,0.38); }
  [data-mode="light"][data-theme="violet"] aside input[type="text"]::placeholder { color: #C4AEF4; opacity: 0.85; }
  [data-mode="light"][data-theme="violet"] .q-chip { background: rgba(196,174,244,0.18); border-color: rgba(196,174,244,0.45); color: #F6F2FF; }
  [data-mode="light"][data-theme="violet"] .q-chip:hover { background: #DCCE40; color: #241349; border-color: #DCCE40; }
  [data-mode="light"][data-theme="violet"] aside button:not(.theme-dot):not(.primary):not(.batch-btn) { background: rgba(255,255,255,0.12); color: #F6F2FF; border-color: rgba(196,174,244,0.32); }
  [data-mode="light"][data-theme="violet"] button.primary { background: linear-gradient(135deg, #DCCE40, #C8B824); border-color: #F3E97A; color: #241349; font-weight: 800; }
  [data-mode="light"][data-theme="violet"] button.batch-btn { background: linear-gradient(135deg, #C4AEF4, #9E82E8); border-color: #C4AEF4; color: #241349; font-weight: 800; }
  [data-mode="light"][data-theme="violet"] .hist-item { background: rgba(255,255,255,0.08); color: #F6F2FF; border-color: rgba(196,174,244,0.22); }
  [data-mode="light"][data-theme="violet"] .hist-head, [data-mode="light"][data-theme="violet"] .hist-meta { color: #C4AEF4; }
  [data-mode="light"][data-theme="violet"] .drawer { background: #FFFFFF; color: #27154C; }
  [data-mode="light"][data-theme="violet"] th { background: rgba(196, 174, 244, 0.25); color: #341C67; }

  .mode-btn {
    padding: 3px 8px !important; font-size: 12px !important; border-radius: 999px !important;
    line-height: 1.2; margin-left: 3px;
  }

  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: "Segoe UI", Tahoma, -apple-system, sans-serif;
    color: var(--text);
    background-color: var(--bg);
    background-image:
      radial-gradient(circle at 12% 10%, var(--bg-g1), transparent 34%),
      radial-gradient(circle at 88% 12%, var(--bg-g2), transparent 36%),
      radial-gradient(circle at 50% 96%, var(--bg-g3), transparent 40%);
    background-attachment: fixed;
    transition: background-color 0.2s, color 0.2s;
  }
  ::-webkit-scrollbar { width: 7px; height: 7px; }
  ::-webkit-scrollbar-track { background: transparent; }
  ::-webkit-scrollbar-thumb { background: rgba(100, 116, 139, 0.45); border-radius: 999px; }

  .layout { display: grid; grid-template-columns: 330px 1fr; min-height: 100vh; }
  aside {
    background: var(--aside); backdrop-filter: blur(14px);
    border-right: 1px solid var(--border);
    padding: 16px 14px; display: flex; flex-direction: column; gap: 13px;
    max-height: 100vh; position: sticky; top: 0; overflow-y: auto;
  }
  .brand-row { display: flex; justify-content: space-between; align-items: center; }
  .logo {
    font-size: 18px; font-weight: 800; letter-spacing: -0.3px;
    background: linear-gradient(90deg, var(--accent), var(--accent2), var(--pink));
    -webkit-background-clip: text; -webkit-text-fill-color: transparent;
  }
  .theme-pills { display: flex; gap: 4px; }
  .theme-dot {
    width: 18px; height: 18px; border-radius: 50%; border: 2px solid var(--border);
    cursor: pointer; padding: 0;
  }
  .td-sage   { background: linear-gradient(135deg, #7B9669 50%, #404E3B 50%) !important; border-color: #BAC8B1 !important; }
  .td-ocean  { background: linear-gradient(135deg, #5289AD 50%, #243C4C 50%) !important; border-color: #ACBCBF !important; }
  .td-mocha  { background: linear-gradient(135deg, #BB6C43 50%, #4A413C 50%) !important; border-color: #CCB499 !important; }
  .td-violet { background: linear-gradient(135deg, #DCCE40 50%, #341C67 50%) !important; border-color: #C4AEF4 !important; }

  .scan-box {
    background: var(--panel2); border: 1px solid var(--border);
    border-radius: 14px; padding: 12px; display: flex; flex-direction: column; gap: 8px;
  }
  .scan-box label { font-size: 12px; color: var(--accent); font-weight: 700; }
  input[type="text"] {
    width: 100%; background: var(--bg); color: var(--text);
    border: 1px solid var(--border); border-radius: 9px; padding: 8px 10px;
    font-size: 13px; outline: none; transition: 0.18s;
  }
  input[type="text"]:focus { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(56, 189, 248, 0.16); }

  .quick-chips { display: flex; flex-wrap: wrap; gap: 5px; }
  .q-chip {
    font-size: 10px; padding: 3px 7px; border-radius: 999px;
    background: rgba(56, 189, 248, 0.10); border: 1px solid rgba(56, 189, 248, 0.28);
    color: var(--accent); cursor: pointer; font-weight: 600;
  }
  .q-chip:hover { background: rgba(56, 189, 248, 0.25); }

  button {
    background: var(--panel2); color: var(--text); border: 1px solid var(--border);
    border-radius: 9px; padding: 7px 12px; font-size: 12px; font-weight: 600;
    cursor: pointer; transition: all 0.16s ease;
  }
  button:hover:not(:disabled) { transform: translateY(-1px); border-color: var(--accent); }
  button.primary {
    background: linear-gradient(135deg, #2563eb, #7c3aed);
    border-color: rgba(139, 92, 246, 0.6); color: #fff;
    box-shadow: 0 4px 16px rgba(99, 102, 241, 0.35);
  }
  button.batch-btn {
    background: linear-gradient(135deg, #0284c7, #0ea5e9);
    border-color: rgba(56, 189, 248, 0.5); color: #fff;
  }
  button.success {
    background: linear-gradient(135deg, #059669, #10b981);
    border-color: rgba(52, 211, 153, 0.6); color: #fff;
  }
  button.danger-soft {
    background: rgba(244, 63, 94, 0.14); border-color: rgba(244, 63, 94, 0.38); color: var(--red);
  }
  button.danger-soft:hover:not(:disabled) { background: rgba(244, 63, 94, 0.28); color: #fff; }
  button.filter-btn.active {
    background: linear-gradient(135deg, #2563eb, #7c3aed); border-color: transparent; color: #fff;
  }
  button:disabled { opacity: 0.45; cursor: not-allowed; transform: none; }

  .hist-head { display: flex; justify-content: space-between; align-items: center; font-size: 12px; color: var(--muted); font-weight: 700; }
  .hist-list { display: flex; flex-direction: column; gap: 6px; }
  .hist-item {
    background: var(--panel); border: 1px solid var(--border); border-radius: 11px;
    padding: 9px 10px; cursor: pointer; transition: all 0.15s ease;
  }
  .hist-item:hover { border-color: var(--accent); }
  .hist-item.active {
    background: linear-gradient(135deg, rgba(37, 99, 235, 0.22), rgba(124, 58, 237, 0.18));
    border-color: var(--accent);
  }
  .hist-top { display: flex; justify-content: space-between; align-items: center; gap: 6px; }
  .hist-brand { font-size: 13px; font-weight: 700; display: flex; align-items: center; gap: 5px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .hist-meta { font-size: 11px; color: var(--muted); margin-top: 4px; display: flex; justify-content: space-between; }
  .pill-live {
    background: rgba(16,185,129,0.22); border: 1px solid rgba(52,211,153,0.45);
    color: var(--green); font-size: 10px; padding: 1px 6px; border-radius: 999px; flex-shrink: 0;
  }
  .del-icon { background: transparent; border: none; color: var(--muted); padding: 2px 5px; font-size: 13px; }
  .del-icon:hover { background: rgba(244,63,94,0.22); color: var(--red); transform: none; }

  main { padding: 20px 24px 60px; overflow-x: hidden; }
  .topbar {
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
    gap: 12px; margin-bottom: 16px; background: var(--panel);
    border: 1px solid var(--border); border-radius: 16px; padding: 15px 18px;
  }
  h1 { margin: 0; font-size: 21px; }
  .sub { font-size: 12px; color: var(--muted); margin-top: 3px; }
  .actions { display: flex; flex-wrap: wrap; gap: 7px; align-items: center; }

  .log-box {
    display: none; background: #020617; color: #e2e8f0; border: 1px solid rgba(56, 189, 248, 0.45);
    border-radius: 14px; padding: 12px 15px; margin-bottom: 16px;
  }
  .log-head { display: flex; justify-content: space-between; align-items: center; font-size: 12px; color: #38bdf8; margin-bottom: 8px; font-weight: 700; }
  pre#logOut { margin: 0; max-height: 210px; overflow-y: auto; font-family: Consolas, monospace; font-size: 12px; white-space: pre-wrap; }

  .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 16px; }
  .kpi {
    background: var(--panel); border: 1px solid var(--border); border-radius: 14px;
    padding: 14px 16px; position: relative; overflow: hidden;
  }
  .kpi::before { content: ""; position: absolute; top: 0; left: 0; right: 0; height: 3px; }
  .k1::before { background: linear-gradient(90deg, #38bdf8, #818cf8); }
  .k2::before { background: linear-gradient(90deg, #f43f5e, #fb7185); }
  .k3::before { background: linear-gradient(90deg, #f59e0b, #fde047); }
  .k4::before { background: linear-gradient(90deg, #10b981, #34d399); }
  .k5::before { background: linear-gradient(90deg, #06b6d4, #a855f7); }
  .kpi-l { font-size: 11px; color: var(--muted); text-transform: uppercase; font-weight: 700; }
  .kpi-v { font-size: 27px; font-weight: 800; margin-top: 4px; }
  .c-red { color: var(--red); } .c-amber { color: var(--amber); } .c-green { color: var(--green); } .c-cyan { color: var(--cyan); }

  .charts-grid { display: grid; grid-template-columns: 320px 1fr; gap: 14px; margin-bottom: 18px; }
  .chart-card {
    background: var(--panel); border: 1px solid var(--border); border-radius: 16px;
    padding: 16px 18px;
  }
  .chart-title { font-size: 13px; font-weight: 700; color: var(--muted); margin-bottom: 12px; text-transform: uppercase; letter-spacing: 0.4px; }
  .donut-wrap { display: flex; align-items: center; gap: 16px; }
  .legend { display: flex; flex-direction: column; gap: 8px; font-size: 12px; }
  .leg-row { display: flex; align-items: center; gap: 7px; }
  .leg-dot { width: 10px; height: 10px; border-radius: 3px; }
  .bars { display: flex; flex-direction: column; gap: 9px; }
  .bar-row { display: grid; grid-template-columns: 150px 1fr 38px; align-items: center; gap: 10px; font-size: 12px; }
  .bar-track { height: 9px; background: rgba(148,163,184,0.16); border-radius: 999px; overflow: hidden; }
  .bar-val { height: 100%; border-radius: 999px; background: linear-gradient(90deg, var(--accent), var(--accent2)); }

  .panel {
    background: var(--panel); border: 1px solid var(--border); border-radius: 16px;
    padding: 16px 18px; margin-bottom: 18px;
  }
  .panel-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 12px; }
  h2 { margin: 0; font-size: 16px; font-weight: 700; }
  .search-mini { width: 210px !important; padding: 6px 10px !important; font-size: 12px !important; }
  .table-wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { padding: 9px 10px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: middle; }
  th { font-size: 11px; color: var(--muted); text-transform: uppercase; background: rgba(148,163,184,0.06); white-space: nowrap; }
  th.sortable { cursor: pointer; user-select: none; }
  th.sortable:hover { color: var(--accent); }
  tbody tr.clickable { cursor: pointer; }
  tbody tr:hover td { background: rgba(56, 189, 248, 0.07); }
  .mono { font-family: Consolas, monospace; font-size: 12px; word-break: break-all; }

  .badge { display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 11px; font-weight: 700; white-space: nowrap; }
  .b-phish { background: rgba(244,63,94,0.18); color: var(--red); border: 1px solid rgba(251,113,133,0.5); }
  .b-susp  { background: rgba(245,158,11,0.18); color: var(--amber); border: 1px solid rgba(251,191,36,0.5); }
  .b-benign{ background: rgba(16,185,129,0.16); color: var(--green); border: 1px solid rgba(52,211,153,0.45); }
  .http-b { padding: 2px 7px; border-radius: 6px; font-family: Consolas, monospace; font-size: 11px; font-weight: 700; }
  .h-1xx { background: rgba(148,163,184,0.22); color: #cbd5e1; border: 1px solid rgba(148,163,184,0.4); }
  .h-2xx, .h-ok { background: rgba(16,185,129,0.20); color: var(--green); border: 1px solid rgba(52,211,153,0.4); }
  .h-3xx { background: rgba(56,189,248,0.20); color: var(--cyan); border: 1px solid rgba(56,189,248,0.45); }
  .h-4xx { background: rgba(245,158,11,0.22); color: var(--amber); border: 1px solid rgba(251,191,36,0.45); }
  .h-5xx, .h-err { background: rgba(244,63,94,0.20); color: var(--red); border: 1px solid rgba(251,113,133,0.45); }
  .h-na  { background: rgba(148,163,184,0.16); color: var(--muted); }
  .http-filter-bar { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px; align-items: center; }
  .http-pill-btn { padding: 4px 10px; font-size: 11px; border-radius: 999px; }
  .http-pill-btn.active { background: linear-gradient(135deg, #404E3B, #7B9669); color: #fff; border-color: transparent; }
  .tag { padding: 2px 8px; border-radius: 6px; font-size: 11px; font-weight: 600; white-space: nowrap; border: 1px solid var(--border); background: var(--panel2); }
  .t-domain { background: rgba(56,189,248,0.15); border-color: rgba(56,189,248,0.45); color: var(--cyan); }
  .t-url    { background: rgba(167,139,250,0.15); border-color: rgba(167,139,250,0.45); color: var(--accent2); }
  .t-ip     { background: rgba(251,191,36,0.15); border-color: rgba(251,191,36,0.45); color: var(--amber); }
  .t-ssl    { background: rgba(244,114,182,0.15); border-color: rgba(244,114,182,0.45); color: var(--pink); }
  .t-fav    { background: rgba(45,212,191,0.15); border-color: rgba(45,212,191,0.45); color: var(--green); }
  .score-wrap { display: flex; align-items: center; gap: 7px; min-width: 100px; }
  .score-bar { flex: 1; height: 6px; background: rgba(148,163,184,0.2); border-radius: 999px; overflow: hidden; }
  .score-fill { height: 100%; border-radius: 999px; }
  .thumb { width: 74px; height: 46px; object-fit: cover; border-radius: 6px; border: 1px solid var(--accent); cursor: pointer; }
  .empty { text-align: center; color: var(--muted); padding: 24px; font-size: 13px; }

  /* Forensic Inspector Drawer */
  .drawer-backdrop {
    display: none; position: fixed; inset: 0; background: rgba(2,6,23,0.65);
    backdrop-filter: blur(3px); z-index: 900; justify-content: flex-end;
  }
  .drawer {
    width: min(560px, 95vw); height: 100vh; background: var(--aside);
    border-left: 1px solid var(--border); padding: 20px; overflow-y: auto;
    display: flex; flex-direction: column; gap: 14px;
    box-shadow: -12px 0 40px rgba(0,0,0,0.5);
  }
  .drawer-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; border-bottom: 1px solid var(--border); padding-bottom: 12px; }
  .d-section { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 12px 14px; }
  .d-title { font-size: 12px; font-weight: 700; color: var(--accent); text-transform: uppercase; margin-bottom: 8px; }
  .kv-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; font-size: 12px; }
  .kv-box { background: var(--panel2); border-radius: 8px; padding: 7px 9px; }
  .kv-k { font-size: 10px; color: var(--muted); text-transform: uppercase; }
  .kv-v { font-weight: 700; margin-top: 2px; word-break: break-all; }
  .prov-grid { display: flex; flex-wrap: wrap; gap: 6px; }
  .prov-pill { font-size: 11px; padding: 3px 8px; border-radius: 8px; border: 1px solid var(--border); }
  .p-hit { background: rgba(244,63,94,0.2); border-color: rgba(251,113,133,0.55); color: var(--red); font-weight: 700; }
  .p-ok  { background: rgba(16,185,129,0.12); border-color: rgba(52,211,153,0.35); color: var(--green); }
  .drawer-shot { width: 100%; border-radius: 10px; border: 1px solid var(--border); cursor: pointer; }
  .drawer-actions { display: flex; flex-wrap: wrap; gap: 7px; }
  .drawer-actions button { flex: 1 1 auto; font-size: 12px; padding: 7px 10px; font-weight: 700; }
  .btn-probe { background: linear-gradient(135deg, var(--accent), var(--accent2)) !important; color: #fff !important; border: none !important; }
  .btn-wl { background: rgba(16,185,129,0.14); border-color: rgba(52,211,153,0.45); color: var(--green); }
  .btn-wl.active { background: rgba(16,185,129,0.28); border-color: var(--green); }
  .btn-td { background: rgba(244,63,94,0.14); border-color: rgba(251,113,133,0.45); color: var(--red); }
  .wl-pill {
    display: inline-block; margin-left: 6px; padding: 1px 6px; border-radius: 999px;
    font-size: 10px; font-weight: 700; background: rgba(16,185,129,0.18);
    border: 1px solid rgba(52,211,153,0.5); color: var(--green); vertical-align: middle;
  }
  .probe-box { background: var(--panel); border: 1px solid var(--accent); border-radius: 12px; padding: 12px 14px; }
  .probe-meta { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 8px; font-size: 12px; }
  .hdr-wrap { max-height: 200px; overflow-y: auto; border: 1px solid var(--border); border-radius: 8px; background: var(--panel2); margin-top: 8px; }
  .hdr-table { width: 100%; border-collapse: collapse; font-size: 11px; }
  .hdr-table td { padding: 4px 8px; border-bottom: 1px solid rgba(148,163,184,0.12); vertical-align: top; word-break: break-all; }
  .hdr-table td:first-child { width: 34%; color: var(--accent); font-weight: 700; font-family: ui-monospace, Consolas, monospace; }
  .curl-line {
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
    margin-top: 8px; padding: 6px 9px; border-radius: 8px; background: var(--panel2);
    border: 1px solid var(--border); font-size: 11px; font-family: ui-monospace, Consolas, monospace;
  }
  .td-box { background: var(--panel); border: 1px solid rgba(251,113,133,0.55); border-radius: 12px; padding: 12px 14px; }
  .td-tabs { display: flex; gap: 6px; margin-bottom: 8px; }
  .td-tab { font-size: 11px; padding: 4px 10px; border-radius: 999px; }
  .td-tab.active { background: var(--accent); color: #fff; border-color: var(--accent); }
  .td-textarea {
    width: 100%; min-height: 220px; background: var(--panel2); color: var(--text);
    border: 1px solid var(--border); border-radius: 8px; padding: 10px;
    font-size: 11.5px; font-family: ui-monospace, Consolas, monospace; line-height: 1.5; resize: vertical;
  }
  .wl-modal-card {
    width: min(500px, 94vw); max-height: 82vh; background: var(--aside); color: var(--text);
    border: 1px solid var(--border); border-radius: 14px; padding: 18px;
    display: flex; flex-direction: column; gap: 12px; box-shadow: 0 20px 50px rgba(0,0,0,0.55);
  }
  .wl-list { overflow-y: auto; max-height: 45vh; display: flex; flex-direction: column; gap: 6px; }
  .wl-row {
    display: flex; justify-content: space-between; align-items: center; gap: 8px;
    background: var(--panel); border: 1px solid var(--border); border-radius: 9px; padding: 7px 10px; font-size: 12.5px;
  }

  /* Toast */
  .toast {
    position: fixed; bottom: 22px; right: 22px; z-index: 1200;
    background: linear-gradient(135deg, #0f172a, #1e293b); color: #f8fafc;
    border: 1px solid var(--accent); border-radius: 11px; padding: 11px 16px;
    font-size: 13px; font-weight: 600; box-shadow: 0 10px 30px rgba(0,0,0,0.45);
    opacity: 0; pointer-events: none; transform: translateY(10px); transition: 0.22s;
  }
  .toast.show { opacity: 1; transform: translateY(0); }

  .modal { display: none; position: fixed; inset: 0; background: rgba(2,6,23,0.9); z-index: 1100; align-items: center; justify-content: center; padding: 20px; }
  .modal img { max-width: 95%; max-height: 88vh; border-radius: 12px; border: 1px solid var(--accent); }

  @media (max-width: 1050px) { .charts-grid { grid-template-columns: 1fr; } }
  @media (max-width: 900px) { .layout { grid-template-columns: 1fr; } aside { max-height: none; position: static; } }
  @media print { aside, .actions, .log-box, .search-mini { display: none !important; } .layout { grid-template-columns: 1fr; } }
</style>
</head>
<body>
<div class="layout">
  <aside>
    <div class="brand-row">
      <div class="logo">🛡️ SOC Command Center</div>
      <div class="theme-pills" title="สลับธีมสีทั้ง 4 แบบ">
        <button class="theme-dot td-sage" onclick="setTheme('sage')" title="แบบ 1: Sage Forest (#7B9669 / #404E3B)"></button>
        <button class="theme-dot td-ocean" onclick="setTheme('ocean')" title="แบบ 2: Nordic Ocean Slate (#5289AD / #243C4C)"></button>
        <button class="theme-dot td-mocha" onclick="setTheme('mocha')" title="แบบ 3: Terracotta Mocha (#BB6C43 / #4A413C)"></button>
        <button class="theme-dot td-violet" onclick="setTheme('violet')" title="แบบ 4: Royal Violet Gold (#341C67 / #DCCE40)"></button>
        <button id="modeToggleBtn" class="mode-btn" onclick="toggleMode()" title="สลับพื้นหลัง สว่าง / มืด">🌙</button>
      </div>
    </div>

    <div class="scan-box">
      <label for="domainInput">🔍 สแกนเว็บใหม่ (พิมพ์หรือคลิกด้านล่าง)</label>
      <input id="domainInput" type="text" placeholder="เช่น kasikornbank.com, shopee.co.th" />
      <div class="quick-chips">
        <span class="q-chip" onclick="quickScan('kasikornbank.com')">KBank</span>
        <span class="q-chip" onclick="quickScan('scb.co.th')">SCB</span>
        <span class="q-chip" onclick="quickScan('krungthai.com')">KTB</span>
        <span class="q-chip" onclick="quickScan('shopee.co.th')">Shopee</span>
        <span class="q-chip" onclick="quickScan('bitkub.com')">Bitkub</span>
        <span class="q-chip" onclick="quickScan('netflix.com')">Netflix</span>
      </div>
      <button id="scanBtn" class="primary" onclick="startScan()">🚀 เริ่มสแกนทันที</button>
      <button id="batchBtn" class="batch-btn" onclick="startBatch()">📦 สแกน Batch (targets.txt)</button>
    </div>

    <div class="hist-head">
      <span>🕒 ประวัติการสแกน</span>
      <button onclick="loadHistory()" style="padding:3px 9px;font-size:11px;">รีเฟรช</button>
    </div>
    <input id="histSearch" type="text" placeholder="ค้นหาประวัติ..." oninput="renderHistory()" style="padding:6px 9px;font-size:12px;" />
    <div id="histList" class="hist-list"><div class="empty">กำลังโหลด...</div></div>
  </aside>

  <main>
    <div class="topbar">
      <div>
        <h1 id="pageTitle">เลือกประวัติทางซ้าย หรือพิมพ์เว็บเพื่อเริ่มสแกน</h1>
        <div id="pageSub" class="sub">คลิกที่แถวโดเมนใดก็ได้เพื่อเปิด Forensic Inspector ดูคะแนนและหลักฐานเชิงลึก</div>
      </div>
      <div class="actions">
        <button id="liveBtn" class="success" onclick="runCheckLive()" disabled>✅ เช็ก 200 / ตัด 404</button>
        <button id="copyBtn" onclick="copyBlocklist()" disabled>📋 Blocklist</button>
        <button id="dlCsvBtn" onclick="downloadFile('csv')" disabled>⬇️ CSV</button>
        <button id="dlTxtBtn" onclick="downloadFile('txt')" disabled>⬇️ TXT</button>
        <button id="dlJsonBtn" onclick="downloadFile('json')" disabled>⬇️ JSON</button>
        <button onclick="openWhitelistModal()">🛡️ Whitelist (<span id="wlCount">0</span>)</button>
        <button onclick="window.print()">🖨️ PDF</button>
        <button id="delCurBtn" class="danger-soft" onclick="deleteReport(currentFile)" disabled>🗑️ ลบ</button>
      </div>
    </div>

    <div id="logBox" class="log-box">
      <div class="log-head">
        <span id="logTitle">⚙️ กำลังทำงาน...</span>
        <span id="logStatus"></span>
      </div>
      <pre id="logOut"></pre>
    </div>

    <div class="kpi-grid">
      <div class="kpi k1"><div class="kpi-l">ประเมินแล้ว</div><div id="kTotal" class="kpi-v">-</div></div>
      <div class="kpi k2"><div class="kpi-l">🚨 Phishing</div><div id="kPhish" class="kpi-v c-red">-</div></div>
      <div class="kpi k3"><div class="kpi-l">⚠️ Suspicious</div><div id="kSusp" class="kpi-v c-amber">-</div></div>
      <div class="kpi k4"><div class="kpi-l">✅ Benign</div><div id="kBenign" class="kpi-v c-green">-</div></div>
      <div class="kpi k5"><div class="kpi-l">🎯 IOCs</div><div id="kIoc" class="kpi-v c-cyan">-</div></div>
    </div>

    <div class="charts-grid">
      <div class="chart-card">
        <div class="chart-title">📊 สัดส่วนระดับความเสี่ยง</div>
        <div id="donutBox" class="donut-wrap"><div class="empty">รอข้อมูล...</div></div>
      </div>
      <div class="chart-card">
        <div class="chart-title">🛰️ แหล่งที่มาของโดเมนที่ตรวจพบ (Discovery Sources)</div>
        <div id="sourceBars" class="bars"><div class="empty">รอข้อมูล...</div></div>
      </div>
    </div>

    <section class="panel">
      <div class="panel-head">
        <h2>🎯 ตาราง IOC พร้อมใช้งาน (Phishing &amp; Suspicious)</h2>
        <input id="iocSearch" class="search-mini" type="text" placeholder="ค้นหา IOC / IP / ประเทศ..." oninput="renderIocs()" />
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>ประเภท</th><th>Indicator (Defanged)</th><th>ระดับ</th><th>คะแนน</th>
              <th>HTTP</th><th>แหล่งตรวจพบ</th><th>Country / ISP</th><th>SSL SHA-256</th>
            </tr>
          </thead>
          <tbody id="iocBody"><tr><td colspan="8" class="empty">ยังไม่ได้เลือกไฟล์</td></tr></tbody>
        </table>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <h2 id="candTitle">📋 โดเมนทั้งหมดที่ประเมิน (คลิกแถวเพื่อดูรายละเอียด)</h2>
        <div class="actions">
          <input id="candSearch" class="search-mini" type="text" placeholder="ค้นหาโดเมน / IP..." oninput="renderCandidates()" />
          <button class="filter-btn active" onclick="setFilter('all', this)">ทั้งหมด</button>
          <button class="filter-btn" onclick="setFilter('phishing', this)">🚨 Phishing</button>
          <button class="filter-btn" onclick="setFilter('suspicious', this)">⚠️ Suspicious</button>
          <button class="filter-btn" onclick="setFilter('benign', this)">✅ Benign</button>
        </div>
      </div>
      <div id="httpFilterBar" class="http-filter-bar">
        <span style="font-size:11px;color:var(--muted);font-weight:700;">🌐 กรอง HTTP Status:</span>
        <button class="http-pill-btn active" onclick="setHttpFilter('all', this)">ทั้งหมด</button>
        <button class="http-pill-btn" onclick="setHttpFilter('1xx', this)">1xx (<span id="hc1">0</span>)</button>
        <button class="http-pill-btn" onclick="setHttpFilter('2xx', this)">2xx (<span id="hc2">0</span>)</button>
        <button class="http-pill-btn" onclick="setHttpFilter('3xx', this)">3xx (<span id="hc3">0</span>)</button>
        <button class="http-pill-btn" onclick="setHttpFilter('4xx', this)">4xx (<span id="hc4">0</span>)</button>
        <button class="http-pill-btn" onclick="setHttpFilter('5xx', this)">5xx (<span id="hc5">0</span>)</button>
        <button class="http-pill-btn" onclick="setHttpFilter('ERR', this)">N/A (<span id="hcE">0</span>)</button>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th class="sortable" onclick="toggleSort('domain')">โดเมน (Defanged) ↕</th>
              <th>ผลประเมิน</th>
              <th class="sortable" onclick="toggleSort('score')">คะแนน ↕</th>
              <th>HTTP</th><th>IP</th>
              <th class="sortable" onclick="toggleSort('age')">อายุโดเมน ↕</th>
              <th>ที่มา</th><th>Reputation</th><th>รูป</th>
            </tr>
          </thead>
          <tbody id="candBody"><tr><td colspan="9" class="empty">ยังไม่ได้เลือกไฟล์</td></tr></tbody>
        </table>
      </div>
    </section>
  </main>
</div>

<!-- Forensic Inspector Slide-over Drawer -->
<div id="drawerBg" class="drawer-backdrop" onclick="closeDrawer(event)">
  <div class="drawer" onclick="event.stopPropagation()">
    <div class="drawer-head">
      <div>
        <div id="dDomain" class="mono" style="font-size:16px;font-weight:800;"></div>
        <div id="dBadges" style="margin-top:6px;display:flex;gap:8px;align-items:center;"></div>
      </div>
      <button onclick="document.getElementById('drawerBg').style.display='none'">✕ ปิด</button>
    </div>
    <div id="drawerContent" style="display:flex;flex-direction:column;gap:12px;"></div>
  </div>
</div>

<!-- Whitelist Manager Modal -->
<div id="wlModal" class="modal" onclick="closeWhitelistModal(event)">
  <div class="wl-modal-card" onclick="event.stopPropagation()">
    <div style="display:flex;justify-content:space-between;align-items:center;">
      <div>
        <div style="font-size:15px;font-weight:800;">🛡️ จัดการ Whitelist (whitelist.txt)</div>
        <div style="font-size:11.5px;color:var(--muted);margin-top:2px;">โดเมนในรายการนี้จะถูกข้ามอัตโนมัติเวลาสแกนใน main.py</div>
      </div>
      <button onclick="document.getElementById('wlModal').style.display='none'">✕ ปิด</button>
    </div>
    <div style="display:flex;gap:7px;">
      <input id="wlInput" type="text" placeholder="เพิ่มโดเมนปลอดภัย เช่น partner-bank.co.th" style="flex:1;" onkeydown="if(event.key==='Enter') addWhitelistFromModal()" />
      <button class="primary" onclick="addWhitelistFromModal()" style="white-space:nowrap;">+ เพิ่ม</button>
    </div>
    <div id="wlList" class="wl-list"><div class="empty">ยังไม่มีโดเมนใน Whitelist</div></div>
  </div>
</div>

<div id="imgModal" class="modal" onclick="this.style.display='none'">
  <img id="modalImg" src="" alt="Screenshot" />
</div>
<div id="toast" class="toast"></div>

<script>
let historyList = [];
let currentFile = "";
let currentData = null;
let currentFilter = "all";
let currentHttpFilter = "all";
let sortKey = "score";
let sortAsc = false;
let pollTimer = null;
let whitelistSet = new Set();
let currentInspectorCandidate = null;
let lastProbeResult = null;
let takedownLang = "en";

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, m => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[m]));
}
function showToast(msg) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.classList.add('show');
  setTimeout(() => t.classList.remove('show'), 2800);
}
function applyModeUI(mode) {
  document.documentElement.setAttribute('data-mode', mode);
  const btn = document.getElementById('modeToggleBtn');
  if (btn) btn.textContent = mode === 'dark' ? '🌞' : '🌜';
}
function toggleMode() {
  const cur = document.documentElement.getAttribute('data-mode') || 'light';
  const next = cur === 'dark' ? 'light' : 'dark';
  applyModeUI(next);
  localStorage.setItem('soc_mode_v4', next);
  showToast(next === 'dark' ? '🌜 เปลี่ยนเป็นพื้นหลังโหมดมืดแล้ว' : '🌞 เปลี่ยนเป็นพื้นหลังโหมดสว่างแล้ว');
}
function setTheme(name) {
  document.documentElement.setAttribute('data-theme', name);
  localStorage.setItem('soc_theme_v4', name);
  if (name === 'violet' && !localStorage.getItem('soc_mode_v4')) {
    applyModeUI('dark');
  }
  showToast(`เปลี่ยนธีมเป็น ${name.toUpperCase()} แล้ว`);
}
(function initTheme() {
  const savedTheme = localStorage.getItem('soc_theme_v4');
  if (['sage', 'ocean', 'mocha', 'violet'].includes(savedTheme)) {
    document.documentElement.setAttribute('data-theme', savedTheme);
  }
  const savedMode = localStorage.getItem('soc_mode_v4');
  if (savedMode === 'dark' || savedMode === 'light') {
    applyModeUI(savedMode);
  } else {
    applyModeUI(savedTheme === 'violet' ? 'dark' : 'light');
  }
})();

function vBadge(v) {
  const l = String(v || "").toLowerCase();
  if (l === "phishing") return '<span class="badge b-phish">🚨 Phishing</span>';
  if (l === "suspicious") return '<span class="badge b-susp">⚠️ Suspicious</span>';
  return '<span class="badge b-benign">✅ Benign</span>';
}
function httpClassOf(st) {
  if (st === null || st === undefined || st === "") return "ERR";
  const n = Number(st);
  if (Number.isNaN(n)) return "ERR";
  if (n >= 100 && n < 200) return "1xx";
  if (n >= 200 && n < 300) return "2xx";
  if (n >= 300 && n < 400) return "3xx";
  if (n >= 400 && n < 500) return "4xx";
  if (n >= 500 && n < 600) return "5xx";
  return "ERR";
}
function hBadge(st) {
  const cls = httpClassOf(st);
  if (cls === "ERR") return `<span class="http-b h-na">${st ? esc(st) : 'N/A'}</span>`;
  return `<span class="http-b h-${cls}" title="HTTP ${cls}">${Number(st)}</span>`;
}
function typePill(t) {
  const l = String(t || "").toLowerCase();
  const cls = l === "domain" ? "t-domain" : l === "url" ? "t-url" : l === "ip" ? "t-ip" : l.includes("ssl") ? "t-ssl" : l.includes("fav") ? "t-fav" : "";
  return `<span class="tag ${cls}">${esc(t)}</span>`;
}
function scoreBar(sc) {
  const v = Math.max(0, Math.min(100, Number(sc) || 0));
  const col = v >= 70 ? "linear-gradient(90deg,#f43f5e,#fb7185)" : v >= 40 ? "linear-gradient(90deg,#f59e0b,#fbbf24)" : "linear-gradient(90deg,#10b981,#34d399)";
  return `<div class="score-wrap"><div class="score-bar"><div class="score-fill" style="width:${v}%;background:${col};"></div></div><strong>${v}</strong></div>`;
}

function renderCharts(cands) {
  const ph = cands.filter(c => String(c.label||'').toLowerCase() === 'phishing').length;
  const su = cands.filter(c => String(c.label||'').toLowerCase() === 'suspicious').length;
  const be = cands.filter(c => String(c.label||'').toLowerCase() === 'benign').length;
  const tot = Math.max(1, ph + su + be);
  const r = 42, circ = 2 * Math.PI * r;
  const pLen = (ph / tot) * circ;
  const sLen = (su / tot) * circ;
  const bLen = (be / tot) * circ;

  document.getElementById('donutBox').innerHTML = `
    <svg width="114" height="114" viewBox="0 0 114 114">
      <circle cx="57" cy="57" r="${r}" fill="none" stroke="rgba(148,163,184,0.15)" stroke-width="13" />
      <circle cx="57" cy="57" r="${r}" fill="none" stroke="#34d399" stroke-width="13"
        stroke-dasharray="${bLen} ${circ}" stroke-dashoffset="0" transform="rotate(-90 57 57)" />
      <circle cx="57" cy="57" r="${r}" fill="none" stroke="#fbbf24" stroke-width="13"
        stroke-dasharray="${sLen} ${circ}" stroke-dashoffset="${-bLen}" transform="rotate(-90 57 57)" />
      <circle cx="57" cy="57" r="${r}" fill="none" stroke="#fb7185" stroke-width="13"
        stroke-dasharray="${pLen} ${circ}" stroke-dashoffset="${-(bLen+sLen)}" transform="rotate(-90 57 57)" />
      <text x="57" y="54" text-anchor="middle" fill="currentColor" font-size="18" font-weight="800">${cands.length}</text>
      <text x="57" y="69" text-anchor="middle" fill="#94a3b8" font-size="10">DOMAINS</text>
    </svg>
    <div class="legend">
      <div class="leg-row"><span class="leg-dot" style="background:#fb7185"></span>Phishing: <strong>${ph}</strong> (${Math.round(ph*100/tot)}%)</div>
      <div class="leg-row"><span class="leg-dot" style="background:#fbbf24"></span>Suspicious: <strong>${su}</strong> (${Math.round(su*100/tot)}%)</div>
      <div class="leg-row"><span class="leg-dot" style="background:#34d399"></span>Benign: <strong>${be}</strong> (${Math.round(be*100/tot)}%)</div>
    </div>
  `;

  const counts = {};
  cands.forEach(c => { const s = c.source || 'unknown'; counts[s] = (counts[s] || 0) + 1; });
  const entries = Object.entries(counts).sort((a,b) => b[1] - a[1]).slice(0, 6);
  const maxV = Math.max(1, ...entries.map(e => e[1]));
  document.getElementById('sourceBars').innerHTML = entries.length ? entries.map(([k,v]) => `
    <div class="bar-row">
      <span class="mono" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${esc(k)}</span>
      <div class="bar-track"><div class="bar-val" style="width:${Math.round(v*100/maxV)}%"></div></div>
      <strong style="text-align:right">${v}</strong>
    </div>
  `).join('') : '<div class="empty">ไม่มีข้อมูลแหล่งที่มา</div>';
}

function resetView() {
  currentFile = ""; currentData = null;
  document.getElementById('pageTitle').textContent = 'เลือกประวัติทางซ้าย หรือพิมพ์เว็บเพื่อเริ่มสแกน';
  document.getElementById('pageSub').textContent = 'คลิกที่แถวโดเมนใดก็ได้เพื่อเปิด Forensic Inspector ดูคะแนนและหลักฐานเชิงลึก';
  ['liveBtn','copyBtn','dlCsvBtn','dlTxtBtn','dlJsonBtn','delCurBtn'].forEach(id => document.getElementById(id).disabled = true);
  ['kTotal','kPhish','kSusp','kBenign','kIoc'].forEach(id => document.getElementById(id).textContent = '-');
  document.getElementById('iocBody').innerHTML = '<tr><td colspan="8" class="empty">ยังไม่ได้เลือกไฟล์</td></tr>';
  document.getElementById('candBody').innerHTML = '<tr><td colspan="9" class="empty">ยังไม่ได้เลือกไฟล์</td></tr>';
}

async function loadHistory(selectFirst = false) {
  const res = await fetch('/api/reports');
  historyList = await res.json();
  renderHistory();
  if (selectFirst && !currentFile && historyList.length) {
    loadReport(historyList[0].filename);
  } else if (!historyList.length) {
    resetView();
  }
}

function renderHistory() {
  const q = (document.getElementById('histSearch').value || '').trim().toLowerCase();
  const filtered = historyList.filter(item =>
    !q || item.brand.toLowerCase().includes(q) || item.filename.toLowerCase().includes(q)
  );
  const box = document.getElementById('histList');
  if (!filtered.length) {
    box.innerHTML = '<div class="empty">ไม่พบประวัติการสแกน</div>';
    return;
  }
  box.innerHTML = filtered.map(item => `
    <div class="hist-item ${item.filename === currentFile ? 'active' : ''}" onclick="loadReport('${esc(item.filename)}')">
      <div class="hist-top">
        <div class="hist-brand">
          <span>${esc(item.brand)}</span>
          ${item.is_live_filtered ? '<span class="pill-live">200 Live</span>' : ''}
        </div>
        <button class="del-icon" title="ลบไฟล์นี้" onclick="event.stopPropagation(); deleteReport('${esc(item.filename)}')">🗑️</button>
      </div>
      <div class="hist-meta">
        <span>🚨${item.phishing} ⚠️${item.suspicious} ✅${item.benign}</span>
        <span>${esc(item.mtime.slice(5, 16))}</span>
      </div>
    </div>
  `).join('');
}

async function deleteReport(filename) {
  if (!filename) return;
  if (!confirm(`ต้องการลบประวัติ "${filename}" (และไฟล์ CSV/TXT คู่กัน) ใช่ไหมครับ?`)) return;
  const res = await fetch('/api/delete', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({file: filename})
  });
  const data = await res.json();
  if (!res.ok) return showToast(data.error || 'ลบไฟล์ไม่สำเร็จ');
  showToast(`🗑️ ลบเรียบร้อย (${(data.deleted || []).length} ไฟล์)`);
  if (currentFile === filename) { currentFile = ""; currentData = null; }
  await loadWhitelist();
loadHistory(true);
}

async function loadReport(filename) {
  currentFile = filename;
  const res = await fetch('/api/report?file=' + encodeURIComponent(filename));
  if (!res.ok) return;
  currentData = await res.json();
  renderHistory();
  renderReport();
}

function renderReport() {
  if (!currentData) return;
  const d = currentData;
  const cands = d.candidates || [];
  const iocs = d.iocs || {};
  const recs = iocs.records || [];

  document.getElementById('pageTitle').textContent = `🎯 ${d.brand || currentFile}`;
  document.getElementById('pageSub').textContent = `ไฟล์: ${currentFile} | URL: ${d.normalized_url || '-'}`;
  ['liveBtn','dlCsvBtn','dlTxtBtn','dlJsonBtn','delCurBtn'].forEach(id => document.getElementById(id).disabled = false);
  document.getElementById('copyBtn').disabled = !(iocs.domains && iocs.domains.length);

  const phish = cands.filter(c => String(c.label||'').toLowerCase() === 'phishing').length;
  const susp  = cands.filter(c => String(c.label||'').toLowerCase() === 'suspicious').length;
  const ben   = cands.filter(c => String(c.label||'').toLowerCase() === 'benign').length;

  document.getElementById('kTotal').textContent = cands.length;
  document.getElementById('kPhish').textContent = phish;
  document.getElementById('kSusp').textContent = susp;
  document.getElementById('kBenign').textContent = ben;
  document.getElementById('kIoc').textContent = recs.length;

  const hc = { '1xx': 0, '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0, 'ERR': 0 };
  cands.forEach(c => {
    const st = ((c.evidence || {}).liveness || {}).http_status;
    hc[httpClassOf(st)]++;
  });
  document.getElementById('hc1').textContent = hc['1xx'];
  document.getElementById('hc2').textContent = hc['2xx'];
  document.getElementById('hc3').textContent = hc['3xx'];
  document.getElementById('hc4').textContent = hc['4xx'];
  document.getElementById('hc5').textContent = hc['5xx'];
  document.getElementById('hcE').textContent = hc['ERR'];

  renderCharts(cands);
  renderIocs();
  renderCandidates();
}

function renderIocs() {
  if (!currentData) return;
  const q = (document.getElementById('iocSearch').value || '').trim().toLowerCase();
  const recs = ((currentData.iocs || {}).records || []).filter(r => !q || JSON.stringify(r).toLowerCase().includes(q));
  document.getElementById('iocBody').innerHTML = recs.length ? recs.map(r => `
    <tr>
      <td>${typePill(r.type)}</td>
      <td class="mono">${esc(r.defanged || r.indicator)}</td>
      <td>${vBadge(r.verdict)}</td>
      <td>${scoreBar(r.score)}</td>
      <td>${hBadge(r.http_status)}</td>
      <td>${esc(r.sources || '-')}</td>
      <td>${esc([r.country, r.isp].filter(Boolean).join(' / ') || '-')}</td>
      <td class="mono" title="${esc(r.tls_sha256 || '')}">${r.tls_sha256 ? esc(r.tls_sha256.slice(0,14) + '...') : '-'}</td>
    </tr>
  `).join('') : '<tr><td colspan="8" class="empty">ไม่พบ IOC ที่ตรงกับเงื่อนไข</td></tr>';
}

function setFilter(f, btn) {
  currentFilter = f;
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  if (btn) btn.classList.add('active');
  renderCandidates();
}
function setHttpFilter(hf, btn) {
  currentHttpFilter = hf;
  document.querySelectorAll('.http-pill-btn').forEach(b => b.classList.remove('active'));
  if (btn) btn.classList.add('active');
  renderCandidates();
}

function toggleSort(key) {
  if (sortKey === key) sortAsc = !sortAsc; else { sortKey = key; sortAsc = false; }
  renderCandidates();
}

function renderCandidates() {
  if (!currentData) return;
  const q = (document.getElementById('candSearch').value || '').trim().toLowerCase();
  const indexed = (currentData.candidates || []).map((c, idx) => ({c, idx})).filter(({c}) => {
    const mv = currentFilter === 'all' || String(c.label||'').toLowerCase() === currentFilter;
    const st = ((c.evidence || {}).liveness || {}).http_status;
    const mh = currentHttpFilter === 'all' || httpClassOf(st) === currentHttpFilter;
    const mt = !q || String(c.domain||'').toLowerCase().includes(q) || String((c.evidence||{}).resolved_ip||'').toLowerCase().includes(q);
    return mv && mh && mt;
  });

  indexed.sort((a, b) => {
    let va, vb;
    if (sortKey === 'domain') { va = String(a.c.domain||''); vb = String(b.c.domain||''); return sortAsc ? va.localeCompare(vb) : vb.localeCompare(va); }
    if (sortKey === 'age') { va = Number((a.c.signals||{}).domain_age_days ?? -1); vb = Number((b.c.signals||{}).domain_age_days ?? -1); }
    else { va = Number(a.c.score || 0); vb = Number(b.c.score || 0); }
    return sortAsc ? va - vb : vb - va;
  });

  document.getElementById('candTitle').textContent = `📋 โดเมนที่ประเมิน (${indexed.length} รายการ — คลิกแถวเพื่อเจาะลึก)`;
  document.getElementById('candBody').innerHTML = indexed.length ? indexed.map(({c, idx}) => {
    const dom = String(c.domain || '').replace(/\./g, '[.]');
    const ev = c.evidence || {};
    const sig = c.signals || {};
    const st = (ev.liveness || {}).http_status;
    const age = sig.domain_age_days !== null && sig.domain_age_days !== undefined ? `${sig.domain_age_days} วัน` : '-';
    const rep = (sig.reputation || []).join(', ') || '-';
    const shot = c._shot_data_uri
      ? `<img class="thumb" src="${c._shot_data_uri}" onclick="event.stopPropagation(); openModal('${c._shot_data_uri}')" />`
      : '-';
    return `
      <tr class="clickable" onclick="openInspector(${idx})">
        <td class="mono">${esc(dom)}${isDomainWhitelisted(c.domain) ? '<span class="wl-pill">🛡️ WL</span>' : ''}</td>
        <td>${vBadge(c.label)}</td>
        <td>${scoreBar(c.score)}</td>
        <td>${hBadge(st)}</td>
        <td class="mono">${esc(ev.resolved_ip || '-')}</td>
        <td>${esc(age)}</td>
        <td><span class="tag">${esc(c.source || '-')}</span></td>
        <td>${esc(rep)}</td>
        <td>${shot}</td>
      </tr>
    `;
  }).join('') : '<tr><td colspan="9" class="empty">ไม่มีรายการในหมวดนี้</td></tr>';
}

function isDomainWhitelisted(domain) {
  const d = String(domain || '').trim().toLowerCase().replace(/^www\./, '');
  if (!d) return false;
  if (whitelistSet.has(d)) return true;
  for (const w of whitelistSet) {
    if (d.endsWith('.' + w)) return true;
  }
  return false;
}

async function loadWhitelist() {
  try {
    const res = await fetch('/api/whitelist');
    const data = await res.json();
    whitelistSet = new Set((data.domains || []).map(x => String(x).toLowerCase()));
    const el = document.getElementById('wlCount');
    if (el) el.textContent = whitelistSet.size;
    if (currentData) renderCandidates();
    if (document.getElementById('wlModal').style.display === 'flex') renderWhitelistModal();
  } catch (e) {}
}

function openWhitelistModal() {
  renderWhitelistModal();
  document.getElementById('wlModal').style.display = 'flex';
}
function closeWhitelistModal(e) {
  if (e.target.id === 'wlModal') document.getElementById('wlModal').style.display = 'none';
}
function renderWhitelistModal() {
  const list = Array.from(whitelistSet).sort();
  const box = document.getElementById('wlList');
  if (!list.length) {
    box.innerHTML = '<div class="empty">ยังไม่มีโดเมนใน whitelist.txt</div>';
    return;
  }
  box.innerHTML = list.map(d => `
    <div class="wl-row">
      <span class="mono">${esc(d)}</span>
      <button class="danger-soft" style="padding:3px 9px;font-size:11px;" onclick="toggleWhitelist('${esc(d)}', 'remove')">ลบออก</button>
    </div>
  `).join('');
}
async function addWhitelistFromModal() {
  const inp = document.getElementById('wlInput');
  const domain = (inp.value || '').trim();
  if (!domain) return showToast('⚠️ กรุณาพิมพ์ชื่อโดเมนก่อนครับ');
  await toggleWhitelist(domain, 'add');
  inp.value = '';
}
async function toggleWhitelist(domain, forceAction = null) {
  const action = forceAction || (isDomainWhitelisted(domain) ? 'remove' : 'add');
  try {
    const res = await fetch('/api/whitelist', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({domain, action})
    });
    const data = await res.json();
    if (!res.ok) return showToast('❌ ' + (data.error || 'อัปเดต Whitelist ไม่สำเร็จ'));
    whitelistSet = new Set((data.domains || []).map(x => String(x).toLowerCase()));
    const el = document.getElementById('wlCount');
    if (el) el.textContent = whitelistSet.size;
    showToast((action === 'add' ? '🛡️ ' : '🗑️ ') + (data.message || 'อัปเดต whitelist.txt แล้ว'));
    if (currentData) renderCandidates();
    if (document.getElementById('wlModal').style.display === 'flex') renderWhitelistModal();
    const wlBtn = document.getElementById('drawerWlBtn');
    if (wlBtn && currentInspectorCandidate && String(currentInspectorCandidate.domain || '').toLowerCase() === String(domain || '').toLowerCase()) {
      const inWl = isDomainWhitelisted(domain);
      wlBtn.classList.toggle('active', inWl);
      wlBtn.textContent = inWl ? '✅ อยู่ใน Whitelist (คลิกเพื่อเอาออก)' : '🛡️ เพิ่มเข้า Whitelist';
    }
  } catch (e) {
    showToast('❌ เชื่อมต่อ API ไม่สำเร็จ');
  }
}

function copyText(text, msg) {
  navigator.clipboard.writeText(text).then(() => showToast(msg || '📋 คัดลอกแล้ว!'));
}

async function runLiveProbe(domain) {
  const area = document.getElementById('liveProbeArea');
  const btn = document.getElementById('drawerProbeBtn');
  if (!area) return;
  if (btn) { btn.disabled = true; btn.textContent = '⏳ กำลังยิง GET / curl...'; }
  area.style.display = 'block';
  area.innerHTML = '<div class="probe-box" style="font-size:12px;color:var(--muted);">⏳ กำลังเชื่อมต่อแบบสดไปยัง ' + esc(domain) + ' ...</div>';
  try {
    const res = await fetch('/api/probe', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({domain})
    });
    const p = await res.json();
    if (!res.ok || !p.ok) {
      area.innerHTML = '<div class="probe-box" style="color:var(--red);font-size:12px;">❌ Probe ไม่สำเร็จ: ' + esc(p.error || 'Unknown error') + '</div>';
      return;
    }
    lastProbeResult = p;
    const hdrEntries = Object.entries(p.headers || {});
    const hdrRows = hdrEntries.length
      ? hdrEntries.map(([k, v]) => `<tr><td>${esc(k)}</td><td class="mono">${esc(v)}</td></tr>`).join('')
      : '<tr><td colspan="2" style="color:var(--muted);text-align:center;">ไม่มี Response Headers (เชื่อมต่อไม่สำเร็จ)</td></tr>';
    const chainHtml = (p.redirect_chain || []).length
      ? `<div style="margin-top:6px;font-size:11px;color:var(--muted);">↪️ <b>Redirect Chain:</b> ${(p.redirect_chain || []).map(h => `[${h.status}] ${esc(h.to)}`).join(' → ')}</div>`
      : '';
    const softWarn = p.is_soft_404
      ? '<span class="badge b-4xx">⚠️ Soft-404 Detected</span>'
      : '';
    const fbNote = p.ssl_fallback
      ? '<span class="tag">HTTP Fallback (HTTPS failed)</span>'
      : '';
    area.innerHTML = `
      <div class="probe-box">
        <div class="d-title" style="margin-bottom:6px;">🌐 ผลตรวจสด (Live HTTP GET / curl Probe)</div>
        <div class="probe-meta">
          ${hBadge(p.status_code)}
          <span class="tag">⏱️ ${esc(p.elapsed_ms)} ms</span>
          <span class="tag mono">IP: ${esc(p.resolved_ip || '-')}</span>
          ${softWarn}
          ${fbNote}
        </div>
        <div style="font-size:11.5px;line-height:1.5;">
          <div><b>Final URL:</b> <span class="mono">${esc(p.final_url || '-')}</span></div>
          ${p.title ? `<div><b>Page Title:</b> ${esc(p.title)}</div>` : ''}
          ${p.reason && !p.status_code ? `<div style="color:var(--red);"><b>Error:</b> ${esc(p.reason)}</div>` : ''}
          ${chainHtml}
        </div>
        <div class="curl-line">
          <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${esc(p.curl_cmd || '')}</span>
          <button style="padding:3px 8px;font-size:11px;white-space:nowrap;" onclick='copyText(${JSON.stringify(p.curl_cmd || "")}, "📋 คัดลอกคำสั่ง curl แล้ว!")'>📋 Copy curl</button>
        </div>
        <div style="font-size:11px;font-weight:700;color:var(--muted);margin-top:8px;">📄 HTTP Response Headers (${hdrEntries.length})</div>
        <div class="hdr-wrap"><table class="hdr-table">${hdrRows}</table></div>
      </div>
    `;
    showToast(p.status_code ? `🌐 Live Probe: HTTP ${p.status_code} (${p.elapsed_ms} ms)` : '⚠️ Live Probe: เชื่อมต่อไม่สำเร็จ');
    if (document.getElementById('takedownArea').style.display === 'block') renderTakedownContent();
  } catch (e) {
    area.innerHTML = '<div class="probe-box" style="color:var(--red);font-size:12px;">❌ เรียก Live Probe ไม่สำเร็จ</div>';
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '🌐 Live GET / curl Probe'; }
  }
}

function buildTakedownText(c, lang) {
  const ev = c.evidence || {};
  const sig = c.signals || {};
  const tls = ev.tls || {};
  const providers = (ev.providers || []).filter(p => p.hit).map(p => p.name);
  const brand = (currentData && currentData.brand) || '-';
  const domain = String(c.domain || '');
  const defanged = domain.replace(/\./g, '[.]');
  const ip = (lastProbeResult && lastProbeResult.resolved_ip) || ev.resolved_ip || 'N/A';
  const iocRec = ((currentData && currentData.iocs && currentData.iocs.records) || [])
    .find(r => String(r.indicator || '').toLowerCase() === domain.toLowerCase()) || {};
  const country = iocRec.country || 'N/A';
  const isp = iocRec.isp || 'N/A';
  const httpSt = (lastProbeResult && lastProbeResult.status_code != null)
    ? `${lastProbeResult.status_code} (Live Verified)`
    : ((ev.liveness && ev.liveness.http_status != null) ? String(ev.liveness.http_status) : 'N/A');
  const finalUrl = (lastProbeResult && lastProbeResult.final_url) || `https://${domain}/`;
  const defangedUrl = finalUrl.replace(/^http/i, 'hxxp').replace(/\./g, '[.]');
  const sha256 = tls.sha256_fingerprint || 'N/A';
  const age = sig.domain_age_days != null ? `${sig.domain_age_days} days` : 'Unknown';
  const heurs = (sig.heuristics || []).join(', ') || 'Brand impersonation / lookalike indicators';
  const nowStr = new Date().toISOString();

  if (lang === 'th') {
    const subject = `[แจ้งระงับเว็บฟิชชิ่ง / Takedown Request] โดเมนแอบอ้าง ${brand}: ${defanged}`;
    const body = [
      'เรียน ทีม Abuse / ผู้ดูแลระบบ / ThaiCERT,',
      '',
      `ทีมเฝ้าระวังความปลอดภัย (SOC) ตรวจพบเว็บไซต์ต้องสงสัยแอบอ้างแบรนด์ ${brand} โดยมีรายละเอียดและหลักฐาน (IOC) ดังนี้:`,
      '',
      `- โดเมนปลอม (Defanged): ${defanged}`,
      `- URL ที่ตรวจพบ (Defanged): ${defangedUrl}`,
      `- แบรนด์ที่ถูกแอบอ้าง: ${brand}`,
      `- ระดับความเสี่ยง: ${String(c.label || 'phishing').toUpperCase()} (Score: ${c.score}/100)`,
      `- สถานะ HTTP ล่าสุด: ${httpSt}`,
      `- IP Address: ${ip} | ISP/Hosting: ${isp} (${country})`,
      `- อายุโดเมน: ${age}`,
      `- SSL SHA-256 Fingerprint: ${sha256}`,
      `- Threat Intel ที่ตรวจพบ: ${providers.length ? providers.join(', ') : 'Detected by Heuristic & Similarity Engine'}`,
      `- สัญญาณต้องสงสัย (Heuristics): ${heurs}`,
      `- วันเวลาที่ตรวจพบ (UTC): ${nowStr}`,
      '',
      'จึงขอความอนุเคราะห์ดำเนินการตรวจสอบและระงับการให้บริการ (Takedown / Suspend) โดเมนดังกล่าวโดยเร่งด่วน เพื่อป้องกันความเสียหายต่อผู้ใช้งาน',
      '',
      'ขอแสดงความนับถือ,',
      'SOC Monitoring Team'
    ].join('\n');
    return { subject, body };
  }

  const subject = `[URGENT Phishing Takedown Request] Impersonating ${brand} - ${defanged}`;
  const body = [
    'Dear Abuse / Trust & Safety Team,',
    '',
    `We are reporting an active phishing/impersonation domain targeting ${brand}. Please investigate and suspend/takedown the domain and associated hosting immediately.`,
    '',
    '=== Incident & IOC Details ===',
    `Malicious Domain (Defanged): ${defanged}`,
    `Malicious URL (Defanged): ${defangedUrl}`,
    `Impersonated Brand: ${brand}`,
    `Verdict / Risk Score: ${String(c.label || 'phishing').toUpperCase()} (${c.score}/100)`,
    `HTTP Status: ${httpSt}`,
    `Resolved IP: ${ip}`,
    `ISP / Hosting / Country: ${isp} (${country})`,
    `Domain Age: ${age}`,
    `SSL SHA-256 Fingerprint: ${sha256}`,
    `Threat Intel Detections: ${providers.length ? providers.join(', ') : 'Flagged by Lookalike & Heuristic Analysis'}`,
    `Key Indicators: ${heurs}`,
    `Detected At (UTC): ${nowStr}`,
    '',
    'Screenshots and full forensic logs are available upon request.',
    'Thank you for your prompt assistance.',
    '',
    'Best regards,',
    'SOC Blue Team'
  ].join('\n');
  return { subject, body };
}

function toggleTakedownPanel() {
  const area = document.getElementById('takedownArea');
  if (!area) return;
  if (area.style.display === 'block') {
    area.style.display = 'none';
    return;
  }
  area.style.display = 'block';
  renderTakedownContent();
}

function setTakedownLang(lang) {
  takedownLang = lang;
  renderTakedownContent();
}

function renderTakedownContent() {
  const area = document.getElementById('takedownArea');
  if (!area || !currentInspectorCandidate) return;
  const { subject, body } = buildTakedownText(currentInspectorCandidate, takedownLang);
  const fullText = `Subject: ${subject}\n\n${body}`;
  const mailtoHref = `mailto:?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
  area.innerHTML = `
    <div class="td-box">
      <div class="d-title" style="color:var(--red);margin-bottom:6px;">📧 สร้างรายงาน Takedown / แจ้ง Abuse</div>
      <div class="td-tabs">
        <button class="td-tab ${takedownLang==='en'?'active':''}" onclick="setTakedownLang('en')">🇬🇧 English (Registrar / Hosting)</button>
        <button class="td-tab ${takedownLang==='th'?'active':''}" onclick="setTakedownLang('th')">🇹🇭 ภาษาไทย (ThaiCERT / ทีม SOC)</button>
      </div>
      <textarea id="tdTextArea" class="td-textarea">${esc(fullText)}</textarea>
      <div style="display:flex;gap:8px;margin-top:8px;">
        <button class="primary" style="flex:1;font-size:12px;" onclick="copyText(document.getElementById('tdTextArea').value, '📋 คัดลอกอีเมล Takedown แล้ว!')">📋 คัดลอกอีเมลทั้งหมด</button>
        <a href="${mailtoHref}" style="text-decoration:none;flex:1;"><button style="width:100%;font-size:12px;">✉️ เปิดในแอปอีเมล</button></a>
      </div>
    </div>
  `;
}

function openInspector(idx) {
  if (!currentData) return;
  const c = (currentData.candidates || [])[idx];
  if (!c) return;
  currentInspectorCandidate = c;
  lastProbeResult = null;
  const ev = c.evidence || {};
  const sig = c.signals || {};
  const tls = ev.tls || {};
  const ml = ev.ml_analysis || {};
  const adv = ev.advanced_analysis || {};
  const breakdown = ev.score_breakdown || {};
  const providers = ev.providers || [];

  document.getElementById('dDomain').textContent = String(c.domain || '').replace(/\./g, '[.]');
  document.getElementById('dBadges').innerHTML = `${vBadge(c.label)} ${hBadge((ev.liveness||{}).http_status)} <span class="tag">Score: ${c.score}/100</span>`;

  const bdRows = Object.entries(breakdown).filter(([,v]) => v && v !== 0).map(([k,v]) =>
    `<div class="kv-box"><div class="kv-k">${esc(k)}</div><div class="kv-v">+${esc(v)}</div></div>`
  ).join('') || '<div style="font-size:12px;color:var(--muted)">ไม่มีรายการคะแนนแยกย่อย</div>';

  const provHtml = providers.length ? providers.map(p =>
    `<span class="prov-pill ${p.hit ? 'p-hit' : 'p-ok'}">${p.hit ? '🚨' : '✓'} ${esc(p.name)}</span>`
  ).join('') : '<span style="font-size:12px;color:var(--muted)">ไม่มีข้อมูล Provider</span>';

  const heurHtml = (sig.heuristics || []).length
    ? (sig.heuristics || []).map(h => `<span class="tag">${esc(h)}</span>`).join(' ')
    : '<span style="font-size:12px;color:var(--muted)">ไม่พบสัญญาณ Heuristics</span>';

  const shotHtml = c._shot_data_uri
    ? `<div class="d-section"><div class="d-title">📸 ภาพหลักฐาน Screenshot</div><img class="drawer-shot" src="${c._shot_data_uri}" onclick="openModal('${c._shot_data_uri}')" /></div>`
    : '';

  const inWl = isDomainWhitelisted(c.domain);
  const domEsc = JSON.stringify(String(c.domain || ''));
  document.getElementById('drawerContent').innerHTML = `
    <div class="drawer-actions">
      <button id="drawerProbeBtn" class="btn-probe" onclick='runLiveProbe(${domEsc})'>🌐 Live GET / curl Probe</button>
      <button id="drawerWlBtn" class="btn-wl ${inWl ? 'active' : ''}" onclick='toggleWhitelist(${domEsc})'>${inWl ? '✅ อยู่ใน Whitelist (คลิกเพื่อเอาออก)' : '🛡️ เพิ่มเข้า Whitelist'}</button>
      <button class="btn-td" onclick="toggleTakedownPanel()">📧 สร้างอีเมล Takedown</button>
    </div>
    <div id="liveProbeArea" style="display:none;"></div>
    <div id="takedownArea" style="display:none;"></div>
    ${shotHtml}
    <div class="d-section">
      <div class="d-title">🔎 ข้อมูลพื้นฐาน &amp; SSL/ML</div>
      <div class="kv-grid">
        <div class="kv-box"><div class="kv-k">Resolved IP</div><div class="kv-v mono">${esc(ev.resolved_ip || '-')}</div></div>
        <div class="kv-box"><div class="kv-k">Domain Age</div><div class="kv-v">${sig.domain_age_days != null ? sig.domain_age_days + ' วัน' : '-'}</div></div>
        <div class="kv-box"><div class="kv-k">Visual Similarity</div><div class="kv-v">${adv.visual_similarity ?? '-'}</div></div>
        <div class="kv-box"><div class="kv-k">ML Score</div><div class="kv-v">${ml.ml_score ?? '-'} (${esc(ml.ml_label || '-')})</div></div>
        <div class="kv-box" style="grid-column:1/-1"><div class="kv-k">SSL SHA-256 Fingerprint</div><div class="kv-v mono">${esc(tls.sha256_fingerprint || '-')}</div></div>
      </div>
    </div>
    <div class="d-section">
      <div class="d-title">🧮 รายละเอียดการคิดคะแนน (Score Breakdown)</div>
      <div class="kv-grid">${bdRows}</div>
    </div>
    <div class="d-section">
      <div class="d-title">🛡️ ผลตรวจจาก Threat Intel Providers (${providers.length})</div>
      <div class="prov-grid">${provHtml}</div>
    </div>
    <div class="d-section">
      <div class="d-title">⚡ สัญญาณ Heuristics ที่ตรวจเจอ</div>
      <div class="prov-grid">${heurHtml}</div>
    </div>
  `;
  document.getElementById('drawerBg').style.display = 'flex';
}
function closeDrawer(e) { if (e.target.id === 'drawerBg') document.getElementById('drawerBg').style.display = 'none'; }

function openModal(src) {
  document.getElementById('modalImg').src = src;
  document.getElementById('imgModal').style.display = 'flex';
}

function downloadFile(kind) {
  if (!currentFile) return;
  window.location.href = `/api/download?file=${encodeURIComponent(currentFile)}&kind=${encodeURIComponent(kind)}`;
  showToast(`⬇️ กำลังดาวน์โหลดไฟล์ ${kind.toUpperCase()}...`);
}

function copyBlocklist() {
  if (!currentData || !currentData.iocs) return;
  const lines = [...(currentData.iocs.domains || []), ...(currentData.iocs.ips || [])];
  if (!lines.length) return showToast('ไม่มีรายการ Blocklist ในไฟล์นี้');
  navigator.clipboard.writeText(lines.join('\n')).then(() => showToast(`📋 คัดลอก Blocklist ${lines.length} รายการแล้ว!`));
}

function quickScan(domain) {
  document.getElementById('domainInput').value = domain;
  startScan();
}

async function startScan() {
  const domain = document.getElementById('domainInput').value.trim();
  if (!domain) return showToast('⚠️ กรุณาพิมพ์ชื่อโดเมนก่อนครับ');
  const res = await fetch('/api/scan', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({domain})
  });
  const data = await res.json();
  if (!res.ok) return showToast('❌ ' + (data.error || 'เริ่มสแกนไม่สำเร็จ'));
  showToast(`🚀 เริ่มสแกน ${domain} แล้ว`);
  startPolling();
}

async function startBatch() {
  if (!confirm('ต้องการเริ่มสแกนทุกโดเมนในไฟล์ targets.txt ใช่ไหมครับ? (อาจใช้เวลาหลายนาที)')) return;
  const res = await fetch('/api/batch', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}' });
  const data = await res.json();
  if (!res.ok) return showToast('❌ ' + (data.error || 'เริ่ม Batch Scan ไม่สำเร็จ'));
  showToast('📦 เริ่ม Batch Scan จาก targets.txt แล้ว');
  startPolling();
}

async function runCheckLive() {
  if (!currentFile) return;
  const res = await fetch('/api/check_live', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({file: currentFile})
  });
  const data = await res.json();
  if (!res.ok) return showToast('❌ ' + (data.error || 'เริ่มเช็ก 200/404 ไม่สำเร็จ'));
  showToast('✅ กำลังเช็ก HTTP 200 / ตัด 404...');
  startPolling();
}

function startPolling() {
  document.getElementById('logBox').style.display = 'block';
  if (pollTimer) clearInterval(pollTimer);
  pollTimer = setInterval(pollStatus, 1200);
  pollStatus();
}

async function pollStatus() {
  const res = await fetch('/api/status');
  const st = await res.json();
  document.getElementById('scanBtn').disabled = st.running;
  document.getElementById('batchBtn').disabled = st.running;
  document.getElementById('logTitle').textContent = st.running
    ? `⚙️ กำลังรัน ${st.task_type}: ${st.target}`
    : `✅ เสร็จสิ้น ${st.task_type}: ${st.target} (Exit: ${st.exit_code})`;
  document.getElementById('logStatus').textContent = st.running ? `เริ่มเวลา ${st.started_at}` : `จบเวลา ${st.finished_at}`;
  const pre = document.getElementById('logOut');
  pre.textContent = (st.logs || []).join('\n');
  pre.scrollTop = pre.scrollHeight;

  if (!st.running) {
    clearInterval(pollTimer); pollTimer = null;
    showToast(`✅ งาน ${st.task_type} เสร็จเรียบร้อย!`);
    await loadHistory(false);
    if (historyList.length) loadReport(historyList[0].filename);
  }
}

document.getElementById('domainInput').addEventListener('keydown', e => { if (e.key === 'Enter') startScan(); });
loadHistory(true);
</script>
</body>
</html>
"""


class DashboardHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, obj: Any, status: int = 200) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, html_str: str) -> None:
        body = html_str.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_download(self, content: bytes, filename: str, content_type: str) -> None:
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            self._send_html(HTML_PAGE)
            return

        if parsed.path == "/api/reports":
            self._send_json(_list_reports())
            return

        if parsed.path == "/api/whitelist":
            self._send_json({"domains": _read_whitelist(), "path": os.path.basename(WHITELIST_PATH)})
            return

        if parsed.path == "/api/status":
            with _JOB_LOCK:
                self._send_json(dict(_JOB_STATE))
            return

        if parsed.path == "/api/report":
            qs = parse_qs(parsed.query)
            fname = (qs.get("file") or [""])[0]
            fpath = _safe_data_path(fname)
            if not fpath:
                self._send_json({"error": "file not found"}, status=404)
                return
            try:
                with open(fpath, "r", encoding="utf-8") as f:
                    data = json.load(f)
                for c in data.get("candidates") or []:
                    if isinstance(c, dict):
                        shot = (c.get("evidence") or {}).get("screenshot_path")
                        if shot:
                            uri = _encode_shot(shot)
                            if uri:
                                c["_shot_data_uri"] = uri
                self._send_json(data)
            except Exception as e:
                self._send_json({"error": str(e)}, status=500)
            return

        if parsed.path == "/api/download":
            qs = parse_qs(parsed.query)
            fname = (qs.get("file") or [""])[0]
            kind = (qs.get("kind") or ["json"])[0].lower()
            fpath = _safe_data_path(fname)
            if not fpath:
                self._send_json({"error": "file not found"}, status=404)
                return
            if kind == "json":
                with open(fpath, "rb") as f:
                    self._send_download(f.read(), os.path.basename(fpath), "application/json; charset=utf-8")
                return
            try:
                with open(fpath, "r", encoding="utf-8") as f:
                    data = json.load(f)
                exports = (data.get("meta") or {}).get("ioc_exports") or {}
                exp_path = exports.get(kind)
                if exp_path:
                    safe_exp = _safe_data_path(os.path.basename(exp_path))
                    if safe_exp:
                        with open(safe_exp, "rb") as f:
                            ctype = "text/csv; charset=utf-8" if kind == "csv" else "text/plain; charset=utf-8"
                            self._send_download(f.read(), os.path.basename(safe_exp), ctype)
                        return
                # Fallback: generate CSV/TXT on the fly from JSON iocs
                iocs = data.get("iocs") or {}
                stem = os.path.splitext(os.path.basename(fpath))[0]
                if kind == "txt":
                    lines = (iocs.get("domains") or []) + (iocs.get("ips") or [])
                    self._send_download(("\n".join(lines) + "\n").encode("utf-8"), f"{stem}_blocklist.txt", "text/plain; charset=utf-8")
                    return
                import csv as _csv
                import io as _io
                buf = _io.StringIO()
                recs = iocs.get("records") or []
                fields = ["type", "indicator", "defanged", "verdict", "score", "http_status", "sources", "country", "isp", "tls_sha256"]
                w = _csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
                w.writeheader()
                for r in recs:
                    w.writerow(r)
                self._send_download(buf.getvalue().encode("utf-8-sig"), f"{stem}_iocs.csv", "text/csv; charset=utf-8")
            except Exception as e:
                self._send_json({"error": str(e)}, status=500)
            return

        self._send_json({"error": "not found"}, status=404)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            payload = {}

        if parsed.path == "/api/probe":
            domain = str(payload.get("domain") or "").strip()
            res = _probe_single_domain(domain)
            if not res.get("ok"):
                self._send_json({"ok": False, "error": res.get("error", "Probe failed")}, status=400)
                return
            self._send_json(res)
            return

        if parsed.path == "/api/whitelist":
            domain = str(payload.get("domain") or "").strip()
            action = str(payload.get("action") or "add").strip().lower()
            ok, msg, domains = _update_whitelist(domain, action)
            if not ok:
                self._send_json({"error": msg, "domains": domains}, status=400)
                return
            self._send_json({"ok": True, "message": msg, "domains": domains})
            return

        if parsed.path == "/api/delete":
            fname = str(payload.get("file") or "").strip()
            deleted = _delete_report_and_companions(fname)
            if not deleted:
                self._send_json({"error": "ไม่พบไฟล์ที่ต้องการลบ"}, status=404)
                return
            self._send_json({"deleted": deleted})
            return

        if parsed.path == "/api/scan":
            domain = str(payload.get("domain") or "").strip()
            if not domain or any(ch.isspace() for ch in domain):
                self._send_json({"error": "กรุณาระบุชื่อโดเมนที่ถูกต้อง (ห้ามมีช่องว่าง)"}, status=400)
                return
            main_py = _find_script("main.py")
            if not main_py:
                self._send_json({"error": "ไม่พบไฟล์ main.py"}, status=500)
                return
            ok = _run_background_cmd(
                [sys.executable, main_py, "--domain", domain],
                task_type="Scan",
                target=domain,
            )
            if not ok:
                self._send_json({"error": "มีงานกำลังรันอยู่ รอให้เสร็จก่อนนะครับ"}, status=409)
                return
            self._send_json({"started": True, "domain": domain})
            return

        if parsed.path == "/api/batch":
            main_py = _find_script("main.py")
            targets_txt = os.path.join(BASE_DIR, "targets.txt")
            if not main_py or not os.path.exists(targets_txt):
                self._send_json({"error": "ไม่พบไฟล์ main.py หรือ targets.txt ที่หน้าแรก"}, status=404)
                return
            ok = _run_background_cmd(
                [sys.executable, main_py, "--batch", targets_txt],
                task_type="Batch Scan",
                target="targets.txt",
            )
            if not ok:
                self._send_json({"error": "มีงานกำลังรันอยู่ รอให้เสร็จก่อนนะครับ"}, status=409)
                return
            self._send_json({"started": True})
            return

        if parsed.path == "/api/check_live":
            fname = str(payload.get("file") or "").strip()
            fpath = _safe_data_path(fname)
            if not fpath:
                self._send_json({"error": "ไม่พบไฟล์ผลลัพธ์ใน data/"}, status=404)
                return
            check_py = _find_script("check_live.py")
            if not check_py:
                self._send_json({"error": "ไม่พบไฟล์ check_live.py (วางไว้หน้าแรกหรือใน src/)"}, status=500)
                return
            ok = _run_background_cmd(
                [sys.executable, check_py, fpath],
                task_type="Check Live 200/404",
                target=fname,
            )
            if not ok:
                self._send_json({"error": "มีงานกำลังรันอยู่ รอให้เสร็จก่อนนะครับ"}, status=409)
                return
            self._send_json({"started": True, "file": fname})
            return

        self._send_json({"error": "not found"}, status=404)


def main() -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    server = ThreadingHTTPServer((HOST, PORT), DashboardHandler)
    url = f"http://{HOST}:{PORT}/"
    print(f"🚀 เปิดหน้าเว็บ SOC Command Center แล้วที่: {url} จัดไป")
    print("   (กด Ctrl + C ใน Terminal เพื่อปิดเซิร์ฟเวอร์ค้าบบบ)")
    threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n🛑 ปิดหน้าเว็บ SOC Command Center เรียบร้อยแล้ว")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()