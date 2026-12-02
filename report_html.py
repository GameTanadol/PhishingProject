"""
report_html.py - สร้างรายงานสรุปผล SOC แบบหน้าเว็บ HTML (Self-Contained)
อ่านไฟล์ data/results_*.json หรือ data/live_results_*.json ล่าสุด
แล้วสร้างไฟล์ data/report_<name>.html พร้อมตาราง IOC, คะแนนความเสี่ยง และรูป Screenshot

วิธีใช้งาน:
    python report_html.py                           # ใช้ไฟล์ results_*.json ล่าสุดอัตโนมัติ
    python report_html.py data/results_xxx.json     # ระบุไฟล์ JSON เอง
    python report_html.py --open                    # สร้างเสร็จแล้วเปิดในเบราว์เซอร์ทันที
"""

import argparse
import base64
import glob
import html
import json
import os
import sys
import webbrowser
from typing import Any, Dict, List, Optional


def _esc(val: Any) -> str:
    return html.escape("" if val is None else str(val))


def _find_latest_json(data_dir: str = "data") -> Optional[str]:
    candidates = glob.glob(os.path.join(data_dir, "results_*.json")) + glob.glob(
        os.path.join(data_dir, "live_results_*.json")
    )
    if not candidates:
        return None
    return max(candidates, key=os.path.getmtime)


def _encode_image_data_uri(path: str) -> Optional[str]:
    if not path or not os.path.exists(path):
        return None
    try:
        with open(path, "rb") as f:
            b64 = base64.b64encode(f.read()).decode("ascii")
        return f"data:image/png;base64,{b64}"
    except Exception:
        return None


def _verdict_badge(label: str) -> str:
    low = (label or "").strip().lower()
    if low == "phishing":
        return '<span class="badge badge-phish">🚨 Phishing</span>'
    if low == "suspicious":
        return '<span class="badge badge-susp">⚠️ Suspicious</span>'
    return '<span class="badge badge-benign">✅ Benign</span>'


def _http_badge(status: Any) -> str:
    if status is None or str(status).strip() == "":
        return '<span class="http-badge http-na">N/A</span>'
    s = str(status).strip()
    if s.isdigit():
        code = int(s)
        if 200 <= code < 300:
            return f'<span class="http-badge http-ok">{code}</span>'
        if 300 <= code < 400:
            return f'<span class="http-badge http-redir">{code}</span>'
        return f'<span class="http-badge http-err">{code}</span>'
    return f'<span class="http-badge http-na">{_esc(s)}</span>'


def _score_bar(score: Any) -> str:
    try:
        val = max(0, min(100, int(round(float(score or 0)))))
    except Exception:
        val = 0
    color = "#ef4444" if val >= 70 else ("#f59e0b" if val >= 40 else "#22c55e")
    return (
        f'<div class="score-wrap">'
        f'<div class="score-bar"><div class="score-fill" style="width:{val}%;background:{color};"></div></div>'
        f'<span class="score-num">{val}/100</span>'
        f"</div>"
    )


def build_html_report(data: Dict[str, Any], source_filename: str) -> str:
    brand = str(data.get("brand") or "Unknown Brand")
    norm_url = str(data.get("normalized_url") or "")
    candidates: List[Dict[str, Any]] = data.get("candidates") or []
    iocs: Dict[str, Any] = data.get("iocs") or {}
    meta: Dict[str, Any] = data.get("meta") or {}
    summary: Dict[str, Any] = meta.get("summary") or {}
    timestamps: Dict[str, Any] = meta.get("timestamps") or {}
    ioc_summary: Dict[str, Any] = iocs.get("summary") or {}
    ioc_records: List[Dict[str, Any]] = iocs.get("records") or []
    diff_info: Dict[str, Any] = iocs.get("diff") or {}

    total_discovered = summary.get("total_discovered", len(candidates))
    total_eval = summary.get("total_candidates", len(candidates))
    phishing_cnt = summary.get(
        "phishing", sum(1 for c in candidates if str(c.get("label", "")).lower() == "phishing")
    )
    suspicious_cnt = summary.get(
        "suspicious", sum(1 for c in candidates if str(c.get("label", "")).lower() == "suspicious")
    )
    benign_cnt = summary.get(
        "benign", sum(1 for c in candidates if str(c.get("label", "")).lower() == "benign")
    )
    total_iocs = ioc_summary.get("total_iocs", len(ioc_records))
    finished_at = timestamps.get("finished_at") or timestamps.get("started_at") or "-"

    # New IOC Diff Banner
    new_domains = diff_info.get("defanged_new_domains") or []
    diff_banner_html = ""
    if diff_info.get("previous_report"):
        if new_domains:
            chips = "".join(f'<span class="chip-new">{_esc(d)}</span>' for d in new_domains[:20])
            diff_banner_html = f"""
            <section class="alert-banner">
              <div><strong>🆕 พบโดเมนเสี่ยงใหม่ {len(new_domains)} รายการ</strong> (เทียบกับรอบก่อน: {_esc(diff_info.get('previous_report'))})</div>
              <div class="chip-list">{chips}</div>
            </section>
            """
        else:
            diff_banner_html = f"""
            <section class="info-banner">
              ℹ️ เทียบกับรอบก่อน ({_esc(diff_info.get('previous_report'))}): ไม่พบโดเมนเสี่ยงใหม่เพิ่มเติม (เดิม {diff_info.get('known_count', 0)} รายการ)
            </section>
            """

    # Build Candidate Rows & Screenshot Gallery
    cand_rows_html: List[str] = []
    screenshot_cards_html: List[str] = []

    for c in candidates:
        dom = str(c.get("domain") or "")
        dom_defang = dom.replace(".", "[.]")
        label = str(c.get("label") or "Benign")
        score = c.get("score", 0)
        src = str(c.get("source") or "unknown")
        signals = c.get("signals") or {}
        evidence = c.get("evidence") or {}
        liveness = evidence.get("liveness") or {}
        http_status = liveness.get("http_status")
        ip_val = evidence.get("resolved_ip") or "-"
        age_days = signals.get("domain_age_days")
        age_txt = f"{age_days} วัน" if age_days is not None else "-"
        rep_hits = signals.get("reputation") or []
        rep_txt = ", ".join(str(x) for x in rep_hits) if rep_hits else "-"
        shot_path = evidence.get("screenshot_path") or ""
        data_uri = _encode_image_data_uri(shot_path)

        thumb_html = "-"
        if data_uri:
            thumb_html = (
                f'<img src="{data_uri}" alt="{_esc(dom)}" class="thumb" '
                f'onclick="openModal(this.src, \'{_esc(dom_defang)}\')" title="คลิกเพื่อขยาย" />'
            )
            screenshot_cards_html.append(
                f"""
                <div class="shot-card">
                  <div class="shot-head">
                    <span>{_verdict_badge(label)} <strong>{_esc(dom_defang)}</strong></span>
                    <span>{_http_badge(http_status)}</span>
                  </div>
                  <img src="{data_uri}" alt="{_esc(dom)}" class="shot-img"
                       onclick="openModal(this.src, '{_esc(dom_defang)}')" />
                  <div class="shot-foot">Score: {score}/100 | IP: {_esc(ip_val)} | Age: {_esc(age_txt)}</div>
                </div>
                """
            )

        row_cls = (
            "row-phish"
            if label.lower() == "phishing"
            else ("row-susp" if label.lower() == "suspicious" else "row-benign")
        )
        cand_rows_html.append(
            f"""
            <tr class="{row_cls}" data-verdict="{_esc(label.lower())}">
              <td class="mono">{_esc(dom_defang)}</td>
              <td>{_verdict_badge(label)}</td>
              <td>{_score_bar(score)}</td>
              <td>{_http_badge(http_status)}</td>
              <td class="mono">{_esc(ip_val)}</td>
              <td>{_esc(age_txt)}</td>
              <td><span class="src-tag">{_esc(src)}</span></td>
              <td>{_esc(rep_txt)}</td>
              <td>{thumb_html}</td>
            </tr>
            """
        )

    # Build IOC Rows
    ioc_rows_html: List[str] = []
    blocklist_lines: List[str] = []
    for d in iocs.get("domains") or []:
        blocklist_lines.append(str(d))
    for ip in iocs.get("ips") or []:
        blocklist_lines.append(str(ip))

    for rec in ioc_records:
        ioc_type = str(rec.get("type") or "")
        defanged = str(rec.get("defanged") or rec.get("indicator") or "")
        verdict = str(rec.get("verdict") or "")
        score = rec.get("score", 0)
        http_st = rec.get("http_status", "")
        sources = str(rec.get("sources") or "-")
        asn_isp = " / ".join(
            x for x in (rec.get("country"), rec.get("isp"), rec.get("asn")) if x
        ) or "-"
        tls_sha = str(rec.get("tls_sha256") or "")
        tls_short = f"{tls_sha[:16]}..." if len(tls_sha) > 16 else (tls_sha or "-")

        ioc_rows_html.append(
            f"""
            <tr>
              <td><span class="type-tag">{_esc(ioc_type)}</span></td>
              <td class="mono">{_esc(defanged)}</td>
              <td>{_verdict_badge(verdict)}</td>
              <td>{_esc(score)}/100</td>
              <td>{_http_badge(http_st)}</td>
              <td>{_esc(sources)}</td>
              <td>{_esc(asn_isp)}</td>
              <td class="mono" title="{_esc(tls_sha)}">{_esc(tls_short)}</td>
            </tr>
            """
        )

    shots_section = ""
    if screenshot_cards_html:
        shots_section = f"""
        <section class="panel">
          <h2>📸 หลักฐานภาพหน้าจอเว็บ Phishing (HTTP 200)</h2>
          <div class="shot-grid">
            {''.join(screenshot_cards_html)}
          </div>
        </section>
        """

    blocklist_text = _esc("\n".join(blocklist_lines))

    return f"""<!DOCTYPE html>
<html lang="th">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>SOC Phishing & IOC Report — {_esc(brand)}</title>
<style>
  :root {{
    --bg: #0b1120;
    --panel: #111827;
    --panel-2: #1e293b;
    --border: #263248;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --red: #ef4444;
    --amber: #f59e0b;
    --green: #22c55e;
    --cyan: #38bdf8;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    font-family: "Segoe UI", Tahoma, -apple-system, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
  }}
  .container {{ max-width: 1360px; margin: 0 auto; padding: 28px 20px 60px; }}
  header {{
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-end;
    gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 18px; margin-bottom: 22px;
  }}
  h1 {{ margin: 0; font-size: 26px; letter-spacing: -0.3px; }}
  .subtitle {{ color: var(--muted); font-size: 13px; margin-top: 4px; }}
  .meta-pill {{
    background: var(--panel-2); border: 1px solid var(--border);
    padding: 8px 14px; border-radius: 10px; font-size: 12px; color: var(--muted);
  }}
  .kpi-grid {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 14px; margin-bottom: 22px;
  }}
  .kpi {{
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 12px; padding: 16px 18px;
  }}
  .kpi-label {{ font-size: 12px; color: var(--muted); text-transform: uppercase; }}
  .kpi-val {{ font-size: 30px; font-weight: 700; margin-top: 4px; }}
  .kpi-sub {{ font-size: 12px; color: var(--muted); margin-top: 2px; }}
  .c-red {{ color: var(--red); }}
  .c-amber {{ color: var(--amber); }}
  .c-green {{ color: var(--green); }}
  .c-cyan {{ color: var(--cyan); }}
  .alert-banner {{
    background: rgba(239, 68, 68, 0.12); border: 1px solid rgba(239, 68, 68, 0.45);
    border-radius: 12px; padding: 14px 18px; margin-bottom: 20px;
  }}
  .info-banner {{
    background: rgba(56, 189, 248, 0.08); border: 1px solid rgba(56, 189, 248, 0.3);
    border-radius: 12px; padding: 12px 16px; margin-bottom: 20px; font-size: 13px; color: var(--muted);
  }}
  .chip-list {{ display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; }}
  .chip-new {{
    background: rgba(239, 68, 68, 0.22); border: 1px solid rgba(239, 68, 68, 0.5);
    color: #fecaca; padding: 3px 10px; border-radius: 999px; font-family: Consolas, monospace; font-size: 12px;
  }}
  .panel {{
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 14px; padding: 18px 20px; margin-bottom: 22px;
  }}
  .panel-head {{
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
    gap: 12px; margin-bottom: 14px;
  }}
  h2 {{ margin: 0 0 12px; font-size: 17px; }}
  .panel-head h2 {{ margin: 0; }}
  .btn-group {{ display: flex; flex-wrap: wrap; gap: 8px; }}
  button {{
    background: var(--panel-2); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 6px 12px; font-size: 12px; cursor: pointer;
  }}
  button:hover, button.active {{ background: #2563eb; border-color: #3b82f6; color: #fff; }}
  .table-wrap {{ overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 10px 10px; border-bottom: 1px solid var(--border); vertical-align: middle; }}
  th {{ color: var(--muted); font-weight: 600; font-size: 12px; background: rgba(255,255,255,0.02); white-space: nowrap; }}
  tr:hover td {{ background: rgba(255,255,255,0.02); }}
  .mono {{ font-family: Consolas, "Courier New", monospace; font-size: 12px; word-break: break-all; }}
  .badge {{
    display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 11px; font-weight: 600; white-space: nowrap;
  }}
  .badge-phish {{ background: rgba(239,68,68,0.2); color: #fca5a5; border: 1px solid rgba(239,68,68,0.5); }}
  .badge-susp {{ background: rgba(245,158,11,0.2); color: #fcd34d; border: 1px solid rgba(245,158,11,0.5); }}
  .badge-benign {{ background: rgba(34,197,94,0.16); color: #86efac; border: 1px solid rgba(34,197,94,0.4); }}
  .http-badge {{
    display: inline-block; padding: 2px 7px; border-radius: 6px; font-family: Consolas, monospace; font-size: 11px; font-weight: 700;
  }}
  .http-ok {{ background: rgba(34,197,94,0.2); color: #86efac; }}
  .http-redir {{ background: rgba(56,189,248,0.2); color: #7dd3fc; }}
  .http-err {{ background: rgba(239,68,68,0.2); color: #fca5a5; }}
  .http-na {{ background: rgba(148,163,184,0.18); color: var(--muted); }}
  .src-tag, .type-tag {{
    display: inline-block; padding: 2px 8px; border-radius: 6px;
    background: var(--panel-2); border: 1px solid var(--border); font-size: 11px; color: #cbd5e1; white-space: nowrap;
  }}
  .score-wrap {{ display: flex; align-items: center; gap: 8px; min-width: 115px; }}
  .score-bar {{ flex: 1; height: 7px; background: #1e293b; border-radius: 999px; overflow: hidden; }}
  .score-fill {{ height: 100%; border-radius: 999px; }}
  .score-num {{ font-size: 12px; font-weight: 600; white-space: nowrap; }}
  .thumb {{
    width: 84px; height: 52px; object-fit: cover; border-radius: 6px;
    border: 1px solid var(--border); cursor: pointer;
  }}
  .shot-grid {{
    display: grid; grid-template-columns: repeat(auto-fill, minmax(340px, 1fr)); gap: 16px;
  }}
  .shot-card {{
    background: var(--panel-2); border: 1px solid var(--border); border-radius: 10px; overflow: hidden;
  }}
  .shot-head {{
    display: flex; justify-content: space-between; align-items: center;
    padding: 10px 12px; font-size: 12px; border-bottom: 1px solid var(--border);
  }}
  .shot-img {{ width: 100%; height: 210px; object-fit: cover; display: block; cursor: pointer; }}
  .shot-foot {{ padding: 8px 12px; font-size: 11px; color: var(--muted); font-family: Consolas, monospace; }}
  .modal {{
    display: none; position: fixed; inset: 0; background: rgba(0,0,0,0.85);
    z-index: 999; align-items: center; justify-content: center; padding: 24px;
  }}
  .modal-inner {{ max-width: 1100px; width: 100%; text-align: center; }}
  .modal-inner img {{ max-width: 100%; max-height: 82vh; border-radius: 10px; border: 1px solid var(--border); }}
  .modal-cap {{ margin-top: 10px; font-family: Consolas, monospace; color: #e2e8f0; }}
  textarea.hidden-copy {{ position: absolute; left: -9999px; }}
  @media print {{
    body {{ background: #fff; color: #111; }}
    .panel, .kpi {{ border-color: #ccc; background: #fff; }}
    button {{ display: none; }}
  }}
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>🛡️ SOC Phishing Detection &amp; IOC Report</h1>
      <div class="subtitle">เป้าหมาย: <strong>{_esc(brand)}</strong> ({_esc(norm_url)}) | แหล่งข้อมูล: {_esc(source_filename)}</div>
    </div>
    <div class="meta-pill">อัปเดตล่าสุด (UTC): {_esc(finished_at)}</div>
  </header>

  <section class="kpi-grid">
    <div class="kpi">
      <div class="kpi-label">ประเมินผลแล้ว</div>
      <div class="kpi-val">{total_eval}</div>
      <div class="kpi-sub">จากที่ค้นพบทั้งหมด {total_discovered} โดเมน</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">🚨 Phishing</div>
      <div class="kpi-val c-red">{phishing_cnt}</div>
      <div class="kpi-sub">เสี่ยงสูง ควรบล็อก/Takedown</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">⚠️ Suspicious</div>
      <div class="kpi-val c-amber">{suspicious_cnt}</div>
      <div class="kpi-sub">น่าสงสัย ควรเฝ้าระวัง</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">✅ Benign</div>
      <div class="kpi-val c-green">{benign_cnt}</div>
      <div class="kpi-sub">ยังไม่พบพฤติกรรมหลอกลวง</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">🎯 IOCs ที่สกัดได้</div>
      <div class="kpi-val c-cyan">{total_iocs}</div>
      <div class="kpi-sub">Domain: {ioc_summary.get('unique_domains', 0)} | IP: {ioc_summary.get('unique_ips', 0)}</div>
    </div>
  </section>

  {diff_banner_html}
  {shots_section}

  <section class="panel">
    <div class="panel-head">
      <h2>🎯 รายการ IOC พร้อมใช้งาน (เฉพาะ Phishing &amp; Suspicious)</h2>
      <div class="btn-group">
        <button onclick="copyBlocklist()">📋 คัดลอก Blocklist (Domain + IP)</button>
      </div>
    </div>
    <textarea id="blocklistBox" class="hidden-copy">{blocklist_text}</textarea>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>ประเภท</th>
            <th>Indicator (Defanged)</th>
            <th>ระดับความเสี่ยง</th>
            <th>คะแนน</th>
            <th>HTTP</th>
            <th>แหล่งตรวจพบ</th>
            <th>Country / ISP / ASN</th>
            <th>SSL SHA-256</th>
          </tr>
        </thead>
        <tbody>
          {''.join(ioc_rows_html) if ioc_rows_html else '<tr><td colspan="8" style="text-align:center;color:#94a3b8;">ไม่พบ IOC ที่เป็น Phishing หรือ Suspicious ในรอบนี้</td></tr>'}
        </tbody>
      </table>
    </div>
  </section>

  <section class="panel">
    <div class="panel-head">
      <h2>📋 ผลการประเมินโดเมนทั้งหมด ({len(candidates)} โดเมน)</h2>
      <div class="btn-group">
        <button class="active" onclick="filterTable('all', this)">ทั้งหมด ({len(candidates)})</button>
        <button onclick="filterTable('phishing', this)">🚨 Phishing ({phishing_cnt})</button>
        <button onclick="filterTable('suspicious', this)">⚠️ Suspicious ({suspicious_cnt})</button>
        <button onclick="filterTable('benign', this)">✅ Benign ({benign_cnt})</button>
      </div>
    </div>
    <div class="table-wrap">
      <table id="candTable">
        <thead>
          <tr>
            <th>โดเมน (Defanged)</th>
            <th>ผลประเมิน</th>
            <th>คะแนน</th>
            <th>HTTP</th>
            <th>IP</th>
            <th>อายุโดเมน</th>
            <th>ที่มา</th>
            <th>Reputation Hits</th>
            <th>Screenshot</th>
          </tr>
        </thead>
        <tbody>
          {''.join(cand_rows_html) if cand_rows_html else '<tr><td colspan="9" style="text-align:center;color:#94a3b8;">ไม่มีรายการที่ประเมิน</td></tr>'}
        </tbody>
      </table>
    </div>
  </section>
</div>

<div id="imgModal" class="modal" onclick="this.style.display='none'">
  <div class="modal-inner">
    <img id="modalImg" src="" alt="Screenshot" />
    <div id="modalCap" class="modal-cap"></div>
  </div>
</div>

<script>
function filterTable(verdict, btn) {{
  document.querySelectorAll('.panel-head button').forEach(b => b.classList.remove('active'));
  if (btn) btn.classList.add('active');
  document.querySelectorAll('#candTable tbody tr').forEach(tr => {{
    const v = tr.getAttribute('data-verdict');
    tr.style.display = (verdict === 'all' || v === verdict) ? '' : 'none';
  }});
}}
function openModal(src, caption) {{
  document.getElementById('modalImg').src = src;
  document.getElementById('modalCap').textContent = caption;
  document.getElementById('imgModal').style.display = 'flex';
}}
function copyBlocklist() {{
  const box = document.getElementById('blocklistBox');
  if (!box.value.trim()) {{ alert('ไม่มีรายการ Blocklist ในรอบนี้'); return; }}
  navigator.clipboard.writeText(box.value).then(() => {{
    alert('คัดลอก Blocklist (Domain + IP) เรียบร้อยแล้ว!');
  }}).catch(() => {{
    box.select(); document.execCommand('copy');
    alert('คัดลอก Blocklist เรียบร้อยแล้ว!');
  }});
}}
</script>
</body>
</html>
"""


def main() -> None:
    parser = argparse.ArgumentParser(
        description="แปลงไฟล์ results_*.json เป็นหน้ารายงาน SOC HTML สวย ๆ พร้อมรูป Screenshot และตาราง IOC"
    )
    parser.add_argument(
        "input_json",
        nargs="?",
        help="พาธไฟล์ results_*.json (ถ้าไม่ใส่จะเลือกไฟล์ล่าสุดใน data/ อัตโนมัติ)",
    )
    parser.add_argument(
        "--open",
        action="store_true",
        help="เปิดหน้ารายงาน HTML ในเบราว์เซอร์ทันทีหลังสร้างเสร็จ",
    )
    args = parser.parse_args()

    target = args.input_json or _find_latest_json("data")
    if not target or not os.path.exists(target):
        print("❌ ไม่พบไฟล์ results_*.json ในโฟลเดอร์ data/ — กรุณารัน python main.py ก่อน")
        sys.exit(1)

    with open(target, "r", encoding="utf-8") as f:
        data = json.load(f)

    out_dir = os.path.dirname(target) or "data"
    stem = os.path.splitext(os.path.basename(target))[0]
    out_html = os.path.join(out_dir, f"report_{stem}.html")

    html_doc = build_html_report(data, os.path.basename(target))
    with open(out_html, "w", encoding="utf-8") as f:
        f.write(html_doc)

    abs_path = os.path.abspath(out_html)
    print(f"✅ สร้างรายงาน SOC HTML เรียบร้อยแล้ว: {out_html}")
    if args.open:
        webbrowser.open(f"file:///{abs_path.replace(os.sep, '/')}")


if __name__ == "__main__":
    main()