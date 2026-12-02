"""
web_dashboard.py - หน้าเว็บ SOC Dashboard แบบครบจบในตัวเดียว (ไม่ต้องลงไลบรารีเพิ่ม)
- พิมพ์ชื่อเว็บไหนก็ได้แล้วกดปุ่มสแกนได้ทันทีจากหน้าเว็บ (ดู Log สด ๆ ได้)
- สลับดูประวัติผลสแกนเก่าทั้งหมดในโฟลเดอร์ data/ ได้ใน 1 คลิก
- กดปุ่มเช็ก HTTP 200 / ตัด 404 (check_live.py) จากหน้าเว็บได้ทันที
- ดูตาราง IOC, คัดลอก Blocklist, โหลดไฟล์ CSV/TXT และดูรูป Screenshot ได้ในหน้าเดียว

วิธีรัน:
    python web_dashboard.py
"""

import base64
import glob
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlparse
import webbrowser

HOST = "127.0.0.1"
PORT = 8080
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")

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
                    if len(_JOB_STATE["logs"]) > 400:
                        _JOB_STATE["logs"] = _JOB_STATE["logs"][-400:]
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


HTML_PAGE = r"""<!DOCTYPE html>
<html lang="th">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>SOC Phishing & IOC Live Dashboard</title>
<style>
  :root {
    --bg: #0b1120; --panel: #111827; --panel2: #1e293b; --border: #263248;
    --text: #e2e8f0; --muted: #94a3b8; --red: #ef4444; --amber: #f59e0b;
    --green: #22c55e; --cyan: #38bdf8; --blue: #2563eb;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: "Segoe UI", Tahoma, sans-serif; background: var(--bg); color: var(--text); }
  .layout { display: grid; grid-template-columns: 300px 1fr; min-height: 100vh; }
  aside {
    background: var(--panel); border-right: 1px solid var(--border);
    padding: 18px 14px; display: flex; flex-direction: column; gap: 14px;
    max-height: 100vh; position: sticky; top: 0; overflow-y: auto;
  }
  .logo { font-size: 18px; font-weight: 700; display: flex; align-items: center; gap: 8px; }
  .scan-box {
    background: var(--panel2); border: 1px solid var(--border); border-radius: 12px; padding: 12px;
    display: flex; flex-direction: column; gap: 8px;
  }
  .scan-box label { font-size: 12px; color: var(--muted); font-weight: 600; }
  input[type="text"] {
    width: 100%; background: var(--bg); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 9px 10px; font-size: 13px; outline: none;
  }
  input[type="text"]:focus { border-color: var(--cyan); }
  button {
    background: var(--panel2); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 8px 12px; font-size: 12px; font-weight: 600; cursor: pointer;
  }
  button.primary { background: var(--blue); border-color: #3b82f6; color: #fff; }
  button.primary:hover { background: #1d4ed8; }
  button.success { background: #15803d; border-color: #22c55e; color: #fff; }
  button:disabled { opacity: 0.5; cursor: not-allowed; }
  .hist-head { display: flex; justify-content: space-between; align-items: center; font-size: 12px; color: var(--muted); font-weight: 700; }
  .hist-list { display: flex; flex-direction: column; gap: 6px; }
  .hist-item {
    background: rgba(255,255,255,0.02); border: 1px solid var(--border); border-radius: 10px;
    padding: 9px 10px; cursor: pointer; transition: 0.15s;
  }
  .hist-item:hover, .hist-item.active { background: rgba(37,99,235,0.16); border-color: #3b82f6; }
  .hist-brand { font-size: 13px; font-weight: 700; display: flex; justify-content: space-between; gap: 6px; }
  .hist-meta { font-size: 11px; color: var(--muted); margin-top: 3px; display: flex; justify-content: space-between; }
  .pill-live { background: rgba(34,197,94,0.2); color: #86efac; font-size: 10px; padding: 1px 6px; border-radius: 999px; }

  main { padding: 22px 24px 60px; overflow-x: hidden; }
  .topbar { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 18px; }
  h1 { margin: 0; font-size: 22px; }
  .sub { font-size: 12px; color: var(--muted); margin-top: 3px; }
  .actions { display: flex; flex-wrap: wrap; gap: 8px; }

  .log-box {
    display: none; background: #020617; border: 1px solid #334155; border-radius: 12px;
    padding: 12px 14px; margin-bottom: 18px;
  }
  .log-head { display: flex; justify-content: space-between; align-items: center; font-size: 12px; color: var(--cyan); margin-bottom: 8px; }
  pre#logOut {
    margin: 0; max-height: 220px; overflow-y: auto; font-family: Consolas, monospace;
    font-size: 12px; color: #cbd5e1; white-space: pre-wrap;
  }

  .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 18px; }
  .kpi { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px; }
  .kpi-l { font-size: 11px; color: var(--muted); text-transform: uppercase; }
  .kpi-v { font-size: 26px; font-weight: 700; margin-top: 4px; }
  .c-red { color: var(--red); } .c-amber { color: var(--amber); } .c-green { color: var(--green); } .c-cyan { color: var(--cyan); }

  .panel { background: var(--panel); border: 1px solid var(--border); border-radius: 14px; padding: 16px 18px; margin-bottom: 18px; }
  .panel-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 12px; }
  h2 { margin: 0; font-size: 16px; }
  .table-wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { padding: 9px 10px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: middle; }
  th { font-size: 11px; color: var(--muted); background: rgba(255,255,255,0.02); white-space: nowrap; }
  .mono { font-family: Consolas, monospace; font-size: 12px; word-break: break-all; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; white-space: nowrap; }
  .b-phish { background: rgba(239,68,68,0.2); color: #fca5a5; border: 1px solid rgba(239,68,68,0.5); }
  .b-susp { background: rgba(245,158,11,0.2); color: #fcd34d; border: 1px solid rgba(245,158,11,0.5); }
  .b-benign { background: rgba(34,197,94,0.16); color: #86efac; border: 1px solid rgba(34,197,94,0.4); }
  .http-b { padding: 2px 6px; border-radius: 6px; font-family: Consolas, monospace; font-size: 11px; font-weight: 700; }
  .h-ok { background: rgba(34,197,94,0.2); color: #86efac; }
  .h-err { background: rgba(239,68,68,0.2); color: #fca5a5; }
  .h-na { background: rgba(148,163,184,0.18); color: var(--muted); }
  .tag { background: var(--panel2); border: 1px solid var(--border); padding: 2px 7px; border-radius: 6px; font-size: 11px; white-space: nowrap; }
  .thumb { width: 76px; height: 48px; object-fit: cover; border-radius: 6px; border: 1px solid var(--border); cursor: pointer; }
  .modal { display: none; position: fixed; inset: 0; background: rgba(0,0,0,0.85); z-index: 999; align-items: center; justify-content: center; padding: 20px; }
  .modal img { max-width: 95%; max-height: 85vh; border-radius: 10px; border: 1px solid var(--border); }
  .empty { text-align: center; color: var(--muted); padding: 26px; font-size: 13px; }
  @media (max-width: 900px) { .layout { grid-template-columns: 1fr; } aside { max-height: none; position: static; } }
</style>
</head>
<body>
<div class="layout">
  <aside>
    <div class="logo">🛡️ SOC Phishing UI</div>
    <div class="scan-box">
      <label for="domainInput">🔍 สแกนเว็บใหม่ (พิมพ์ชื่อเว็บไหนก็ได้)</label>
      <input id="domainInput" type="text" placeholder="เช่น kasikornbank.com, shopee.co.th" />
      <button id="scanBtn" class="primary" onclick="startScan()">🚀 เริ่มสแกนทันที</button>
    </div>

    <div class="hist-head">
      <span>🕒 ประวัติการสแกน (ดูย้อนหลังได้)</span>
      <button onclick="loadHistory()" style="padding:3px 8px;font-size:11px;">รีเฟรช</button>
    </div>
    <div id="histList" class="hist-list"><div class="empty">กำลังโหลด...</div></div>
  </aside>

  <main>
    <div class="topbar">
      <div>
        <h1 id="pageTitle">เลือกประวัติทางซ้าย หรือพิมพ์เว็บเพื่อเริ่มสแกน</h1>
        <div id="pageSub" class="sub">ข้อมูลทั้งหมดดึงจากโฟลเดอร์ data/ อัตโนมัติ</div>
      </div>
      <div class="actions">
        <button id="liveBtn" class="success" onclick="runCheckLive()" disabled>✅ เช็ก HTTP 200 / ตัด 404</button>
        <button id="copyBtn" onclick="copyBlocklist()" disabled>📋 คัดลอก Blocklist</button>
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
      <div class="kpi"><div class="kpi-l">ประเมินแล้ว</div><div id="kTotal" class="kpi-v">-</div></div>
      <div class="kpi"><div class="kpi-l">🚨 Phishing</div><div id="kPhish" class="kpi-v c-red">-</div></div>
      <div class="kpi"><div class="kpi-l">⚠️ Suspicious</div><div id="kSusp" class="kpi-v c-amber">-</div></div>
      <div class="kpi"><div class="kpi-l">✅ Benign</div><div id="kBenign" class="kpi-v c-green">-</div></div>
      <div class="kpi"><div class="kpi-l">🎯 IOCs</div><div id="kIoc" class="kpi-v c-cyan">-</div></div>
    </div>

    <section class="panel">
      <div class="panel-head">
        <h2>🎯 ตาราง IOC พร้อมใช้งาน (Phishing &amp; Suspicious)</h2>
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
        <h2 id="candTitle">📋 โดเมนทั้งหมดที่ประเมิน</h2>
        <div class="actions">
          <button onclick="setFilter('all')">ทั้งหมด</button>
          <button onclick="setFilter('phishing')">🚨 Phishing</button>
          <button onclick="setFilter('suspicious')">⚠️ Suspicious</button>
          <button onclick="setFilter('benign')">✅ Benign</button>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>โดเมน (Defanged)</th><th>ผลประเมิน</th><th>คะแนน</th><th>HTTP</th>
              <th>IP</th><th>อายุโดเมน</th><th>ที่มา</th><th>Reputation</th><th>รูป</th>
            </tr>
          </thead>
          <tbody id="candBody"><tr><td colspan="9" class="empty">ยังไม่ได้เลือกไฟล์</td></tr></tbody>
        </table>
      </div>
    </section>
  </main>
</div>

<div id="imgModal" class="modal" onclick="this.style.display='none'">
  <img id="modalImg" src="" alt="Screenshot" />
</div>

<script>
let currentFile = "";
let currentData = null;
let currentFilter = "all";
let pollTimer = null;

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, m => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[m]));
}
function vBadge(v) {
  const l = String(v || "").toLowerCase();
  if (l === "phishing") return '<span class="badge b-phish">🚨 Phishing</span>';
  if (l === "suspicious") return '<span class="badge b-susp">⚠️ Suspicious</span>';
  return '<span class="badge b-benign">✅ Benign</span>';
}
function hBadge(st) {
  if (st === null || st === undefined || st === "") return '<span class="http-b h-na">N/A</span>';
  const n = Number(st);
  if (n >= 200 && n < 300) return `<span class="http-b h-ok">${n}</span>`;
  if (!Number.isNaN(n)) return `<span class="http-b h-err">${n}</span>`;
  return `<span class="http-b h-na">${esc(st)}</span>`;
}

async function loadHistory(selectFirst = false) {
  const res = await fetch('/api/reports');
  const list = await res.json();
  const box = document.getElementById('histList');
  if (!list.length) {
    box.innerHTML = '<div class="empty">ยังไม่มีประวัติการสแกน พิมพ์ชื่อเว็บด้านบนเพื่อเริ่มได้เลย</div>';
    return;
  }
  box.innerHTML = list.map(item => `
    <div class="hist-item ${item.filename === currentFile ? 'active' : ''}" onclick="loadReport('${esc(item.filename)}')">
      <div class="hist-brand">
        <span>${esc(item.brand)}</span>
        ${item.is_live_filtered ? '<span class="pill-live">200 Live</span>' : ''}
      </div>
      <div class="hist-meta">
        <span>🚨${item.phishing} ⚠️${item.suspicious} ✅${item.benign}</span>
        <span>${esc(item.mtime.slice(5, 16))}</span>
      </div>
    </div>
  `).join('');
  if (selectFirst && !currentFile) {
    loadReport(list[0].filename);
  }
}

async function loadReport(filename) {
  currentFile = filename;
  const res = await fetch('/api/report?file=' + encodeURIComponent(filename));
  if (!res.ok) return;
  currentData = await res.json();
  loadHistory(false);
  renderReport();
}

function renderReport() {
  if (!currentData) return;
  const d = currentData;
  const cands = d.candidates || [];
  const iocs = d.iocs || {};
  const recs = iocs.records || [];
  const sum = (d.meta && d.meta.summary) || {};

  document.getElementById('pageTitle').textContent = `🎯 ${d.brand || currentFile}`;
  document.getElementById('pageSub').textContent = `ไฟล์: ${currentFile} | URL: ${d.normalized_url || '-'}`;
  document.getElementById('liveBtn').disabled = false;
  document.getElementById('copyBtn').disabled = !(iocs.domains && iocs.domains.length);

  const phish = cands.filter(c => String(c.label || '').toLowerCase() === 'phishing').length;
  const susp = cands.filter(c => String(c.label || '').toLowerCase() === 'suspicious').length;
  const ben = cands.filter(c => String(c.label || '').toLowerCase() === 'benign').length;

  document.getElementById('kTotal').textContent = cands.length;
  document.getElementById('kPhish').textContent = phish;
  document.getElementById('kSusp').textContent = susp;
  document.getElementById('kBenign').textContent = ben;
  document.getElementById('kIoc').textContent = recs.length;

  const iocBody = document.getElementById('iocBody');
  iocBody.innerHTML = recs.length ? recs.map(r => `
    <tr>
      <td><span class="tag">${esc(r.type)}</span></td>
      <td class="mono">${esc(r.defanged || r.indicator)}</td>
      <td>${vBadge(r.verdict)}</td>
      <td>${esc(r.score)}/100</td>
      <td>${hBadge(r.http_status)}</td>
      <td>${esc(r.sources || '-')}</td>
      <td>${esc([r.country, r.isp].filter(Boolean).join(' / ') || '-')}</td>
      <td class="mono" title="${esc(r.tls_sha256 || '')}">${r.tls_sha256 ? esc(r.tls_sha256.slice(0,14) + '...') : '-'}</td>
    </tr>
  `).join('') : '<tr><td colspan="8" class="empty">ไม่พบ IOC ที่เป็น Phishing / Suspicious ในไฟล์นี้</td></tr>';

  renderCandidates();
}

function setFilter(f) { currentFilter = f; renderCandidates(); }

function renderCandidates() {
  if (!currentData) return;
  const cands = (currentData.candidates || []).filter(c =>
    currentFilter === 'all' || String(c.label || '').toLowerCase() === currentFilter
  );
  document.getElementById('candTitle').textContent = `📋 โดเมนที่ประเมิน (${cands.length} รายการ)`;
  const body = document.getElementById('candBody');
  body.innerHTML = cands.length ? cands.map(c => {
    const dom = String(c.domain || '').replace(/\./g, '[.]');
    const ev = c.evidence || {};
    const sig = c.signals || {};
    const st = (ev.liveness || {}).http_status;
    const age = sig.domain_age_days !== null && sig.domain_age_days !== undefined ? `${sig.domain_age_days} วัน` : '-';
    const rep = (sig.reputation || []).join(', ') || '-';
    const shot = c._shot_data_uri
      ? `<img class="thumb" src="${c._shot_data_uri}" onclick="openModal('${c._shot_data_uri}')" />`
      : '-';
    return `
      <tr>
        <td class="mono">${esc(dom)}</td>
        <td>${vBadge(c.label)}</td>
        <td><strong>${esc(c.score)}</strong>/100</td>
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

function openModal(src) {
  document.getElementById('modalImg').src = src;
  document.getElementById('imgModal').style.display = 'flex';
}

function copyBlocklist() {
  if (!currentData || !currentData.iocs) return;
  const lines = [...(currentData.iocs.domains || []), ...(currentData.iocs.ips || [])];
  if (!lines.length) return alert('ไม่มีรายการ Blocklist');
  navigator.clipboard.writeText(lines.join('\n')).then(() => alert('คัดลอก Blocklist เรียบร้อยแล้ว!'));
}

async function startScan() {
  const domain = document.getElementById('domainInput').value.trim();
  if (!domain) return alert('กรุณาพิมพ์ชื่อโดเมน เช่น kasikornbank.com');
  const res = await fetch('/api/scan', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({domain})
  });
  const data = await res.json();
  if (!res.ok) return alert(data.error || 'เริ่มสแกนไม่สำเร็จ');
  startPolling();
}

async function runCheckLive() {
  if (!currentFile) return;
  const res = await fetch('/api/check_live', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({file: currentFile})
  });
  const data = await res.json();
  if (!res.ok) return alert(data.error || 'เริ่มเช็ก 200/404 ไม่สำเร็จ');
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
  const scanBtn = document.getElementById('scanBtn');
  scanBtn.disabled = st.running;
  document.getElementById('logTitle').textContent = st.running
    ? `⚙️ กำลังรัน ${st.task_type}: ${st.target}`
    : `✅ เสร็จสิ้น ${st.task_type}: ${st.target} (Exit: ${st.exit_code})`;
  document.getElementById('logStatus').textContent = st.running ? `เริ่มเวลา ${st.started_at}` : `จบเวลา ${st.finished_at}`;
  const pre = document.getElementById('logOut');
  pre.textContent = (st.logs || []).join('\n');
  pre.scrollTop = pre.scrollHeight;

  if (!st.running) {
    clearInterval(pollTimer);
    pollTimer = null;
    await loadHistory(false);
    const listRes = await fetch('/api/reports');
    const list = await listRes.json();
    if (list.length) loadReport(list[0].filename);
  }
}

document.getElementById('domainInput').addEventListener('keydown', e => {
  if (e.key === 'Enter') startScan();
});

loadHistory(true);
</script>
</body>
</html>
"""


class DashboardHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return  # เงียบ access log เพื่อไม่ให้ Terminal รก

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

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            self._send_html(HTML_PAGE)
            return

        if parsed.path == "/api/reports":
            self._send_json(_list_reports())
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

        self._send_json({"error": "not found"}, status=404)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            payload = {}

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
    print(f"🚀 เปิดหน้าเว็บ SOC Dashboard แล้วที่: {url}")
    print("   (กด Ctrl + C ใน Terminal เพื่อปิดเซิร์ฟเวอร์)")
    threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n🛑 ปิดหน้าเว็บ SOC Dashboard เรียบร้อยแล้ว")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()