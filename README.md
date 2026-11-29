# 🛡️ ระบบตรวจจับเว็บไซต์ฟิชชิ่ง (Phishing Detection System) v1.5

ระบบตรวจจับโดเมนปลอม/โดเมนแอบอ้างแบรนด์ (typosquatting, brand impersonation) โดยรับโดเมนจริงของแบรนด์ 1 ตัว แล้วค้นหาโดเมนที่น่าสงสัยโดยอัตโนมัติ จากนั้นตรวจสอบแต่ละโดเมนด้วยหลายแหล่งข้อมูลพร้อมกัน (threat-intel reputation, heuristics, การวิเคราะห์เว็บขั้นสูง, ML) แล้วให้คะแนนความเสี่ยงออกมาเป็นรายงาน JSON

## สถาปัตยกรรม (Pipeline)

```
URL/Domain ของแบรนด์
        │
        ▼
1. Discovery — สร้างรายชื่อโดเมนที่น่าสงสัย
   - typo variations ผ่าน **dnstwist** (omission/transposition/bitsquatting/
     homoglyph ฯลฯ) + TLD variation + keyword-combo (login-brand.com ฯลฯ)
   - Certificate Transparency log
   - urlscan.io search
   - กรองด้วย DNS resolve จริงเท่านั้น (ตัดโดเมนไม่มีตัวตนทิ้ง)
   - dedupe ตาม domain (กันโดเมนเดียวขึ้นซ้ำหลายรอบ)
        │
        ▼
2. ต่อโดเมน: เช็ค Liveness ก่อน (DNS resolve + HTTP reachable)
   - เข้าไม่ได้ (timeout / connection refused / SSL fail / 4xx-5xx) → ข้ามทิ้งทันที
     (429 ได้ retry พร้อม backoff ก่อนตัดสินว่าเข้าไม่ได้จริง)
   - ตัด official domain + subdomains ออก (ไม่นับเป็น candidate)
   - ตัด parked/for-sale domain ออก
        │
        ▼
3. Login Path Scanner — สแกน common paths (รวม root `/`) หาว่ามี password
   field หรือเปล่า ผ่าน BeautifulSoup parsing จริง + headless-browser
   fallback สำหรับฟอร์มที่ render ด้วย JavaScript (SPA)
        │
        ▼
4. Favicon Hash — hash favicon แบบ Shodan (mmh3) เทียบกับ official site
        │
        ▼
5. Redirect-Off-Host — ตรวจ redirect แบบ hybrid: HTTP 301/302 → JS/meta-
   refresh (regex) → headless-browser fallback สำหรับ multi-hop bounce chain
   (เช่น typo-domain → URL shortener → affiliate/gambling site) โดเมนที่
   redirect ออกไป host อื่น (ไม่ใช่ตัวเอง/ไม่ใช่ official) หรือไปยัง parking
   marketplace ถูก **ตัดออกจากผลลัพธ์ทันที** ไม่เข้าสู่ขั้นตอนให้คะแนน
        │
        ▼
6. DNS Blocklist — Quad9 + Spamhaus DBL (ไม่ต้องใช้ API key)
        │
        ▼
7. Reputation providers (11 แหล่ง)
        │
        ▼
8. Heuristics — keyword density (≥3 คำ + ≥0.2% ของเนื้อหา), form, hotlink โลโก้จริง, free hosting
        │
        ▼
9. Advanced analysis — SSL, redirect chain, JS obfuscation, form analysis,
   URL entropy, DNS analysis, visual similarity (เทียบกับเว็บจริง)
        │
        ▼
10. Network/registration signals (ของจริง ไม่ใช่ mock)
    - Geolocation + proxy/anonymizer flag (ip-api.com)
    - อายุโดเมน (WHOIS, fallback เป็น RDAP สำหรับ TLD ที่ WHOIS ใช้ไม่ได้ เช่น .co.th)
        │
        ▼
11. ML scoring (feature-based)
        │
        ▼
12. รวมคะแนน (compute_score_v3 + aggregate_provider_score) → label: Phishing / Suspicious / Benign
        │
        ▼
13. บันทึกผลลง data/results_<brand>_<timestamp>.json
```

## ✨ คุณสมบัติหลัก

### 🔍 การค้นหาโดเมนที่น่าสงสัย (`src/discovery.py`)
- **Typo variations ผ่าน dnstwist** — permutation engine มาตรฐานวงการ
  ครอบคลุม omission/transposition/repetition/vowel-swap/replacement/
  addition/insertion/bitsquatting/hyphenation/IDN-homoglyph ฯลฯ เรียงตาม
  priority ที่คนจดโดเมนจริงใช้บ่อย (ASCII typo ก่อน, homoglyph ท้ายสุด)
  ผลลัพธ์ deterministic — รันซ้ำได้ candidate ชุดเดิมทุกครั้ง
- TLD variation (netflix.net, netflix.io, ...) + keyword-combo
  (login-netflix.com, netflix-verify.com, ...) — จองโควตาแยกจาก typo กัน
  ไม่ให้ dnstwist เบียดกลุ่มอื่นหาย
- Certificate Transparency log search
- urlscan.io domain search
- กรองเฉพาะโดเมนที่ resolve DNS ได้จริง พร้อม dedupe กันโดเมนซ้ำ

### 🛡️ การตรวจสอบจาก Security/Reputation Providers (`src/providers/`)
| Provider | ต้องมี API key | หมายเหตุ |
|---|---|---|
| VirusTotal | ✅ | ฐานข้อมูล malware/phishing ใหญ่ |
| Google Safe Browsing | ✅ | Google official |
| OTX (AlienVault) | ✅ | community threat intel |
| URLScan | ✅ (optional) | submit + ค้นหา observed domain |
| OpenPhish | ❌ ฟรี | phishing feed |
| URLhaus | ❌ ฟรี | malware URL database (abuse.ch) |
| PhishStats | ❌ ฟรี | phishing scoring database |
| SCUMWARE | ❌ ฟรี | malware site database |
| **PhishTank** | optional | community-verified phishing DB. ไม่มี key ก็ใช้ได้ (rate limit ต่ำกว่า) — **การลงทะเบียนคีย์ใหม่ปิดอยู่ชั่วคราว (Cisco Talos revamp ระบบ)** |
| **IPQualityScore** | ✅ | Malicious URL Scanner API — วิเคราะห์ลึก (phishing/malware/risk score) ฟรี 5,000 query/เดือน |
| **ThreatFox** (abuse.ch) | optional | IOC database (malware/phishing C2). ไม่มี key ก็ query ได้ key ใช้เพิ่ม rate limit |

แต่ละ provider คืนผลรูปแบบเดียวกัน:
```python
{"name": str, "category": "provider", "hit": bool, "weight": int, "details": dict}
```
provider ไม่ throw exception ออกมา — error ถูกจับแล้วเก็บใน `details["error"]` เสมอ เพื่อไม่ให้ provider ตัวเดียวพังกระทบทั้ง pipeline

### 🧠 การวิเคราะห์ขั้นสูง
- **Heuristic Analysis**: keyword phishing (login/verify/secure/...), form detection, hotlink โลโก้แบรนด์จริง, free hosting detection
- **Domain Parking Detection**: ตรวจจับหน้า "for sale"/"domain parking" — กันไม่ให้หน้าขายโดเมนที่ดันมี keyword คล้าย phishing ถูกฟ้องผิด
- **Machine Learning**: feature-based scoring (`src/ml_enhancement.py`)
- **Visual Similarity**: เทียบความคล้ายหน้าเว็บกับเว็บจริงของแบรนด์
- **SSL/TLS Analysis**: ตรวจใบรับรอง, การหมดอายุ, hostname mismatch
- **JavaScript Obfuscation Detection**
- **Form Analysis**: ฟอร์มน่าสงสัย (ขอ credential มากเกินจำเป็น ฯลฯ)
- **DNS Analysis**: ความน่าสงสัยของ DNS configuration
- **Liveness Check**: DNS resolve + HTTP reachable จริง — โดเมนที่ตายแล้ว/parked ไม่ active จะถูกตัดออกจากผลตั้งแต่ต้น ไม่ถูกนำมาคิดคะแนนหรือขึ้น log เลย

### 🌐 Network/Registration Intelligence (ของจริง ไม่ใช่ mock)
- **Geolocation**: ip-api.com (ฟรี ไม่ต้อง API key, 45 req/min) — ได้ country, city, ISP/hosting provider, ASN, proxy/anonymizer flag จริง
- **Domain Age**: WHOIS จริงผ่าน `python-whois`, fallback เป็น RDAP (HTTPS) สำหรับ TLD ที่ WHOIS socket ใช้ไม่ได้ (เช่น `.co.th` ที่ THNIC ปฏิเสธ raw WHOIS query)
- **Dark Web Mentions**: ไม่มีแหล่งข้อมูลฟรีที่น่าเชื่อถือ ปัจจุบันคืนค่าว่างเสมอ (ไม่เดา/ไม่ fabricate ข้อมูล) — ใส่ provider จริงเพิ่มได้ในอนาคตถ้ามี

> หมายเหตุประวัติ: เดิมระบบใช้ `random.choice()`/`random.randint()` สุ่มค่า geolocation/domain age/dark-web mention ทั้งหมด ทำให้เว็บปกติขึ้นว่า "อยู่รัสเซีย ใช้ Tor" ได้ — แก้แล้วเป็นข้อมูลจริงทั้งหมดตามตารางบนนี้

### 📊 ระบบให้คะแนน (`src/scoring.py` — `compute_score_v3`)

หลักการสำคัญ: **weighted provider score** (v1.4) — แทนที่จะนับแค่จำนวน provider ที่ flag ระบบนำ weight จริงของแต่ละ provider มารวมกัน (VT detect หนัก = score สูงกว่า OTX detect เบา) จากนั้นบวก multi-source bonus เมื่อมีหลาย provider ยืนยันพร้อมกัน

| สัญญาณ | คะแนน |
|---|---|
| Weighted provider score (aggregate จาก 11 provider, cap 60) | สูงสุด +60 |
| Multi-source bonus (3+ provider hit) | +10 |
| Multi-source bonus (2 provider hit) | +5 |
| DNS Blocklist — Quad9 หรือ Spamhaus DBL | +20 |
| Keyword phishing density (≥3 คำ + form) | +18 |
| โดเมนอายุ < 90 วัน | +12 |
| Login form พบที่ common paths | +10 |
| Free hosting | +8 |
| Hotlink โลโก้แบรนด์จริง | +8 |
| Visual similarity > 0.8 | +15 |
| SSL issues | +10 |
| Redirect chain > 3 | +8 |
| JavaScript obfuscation | +12 |
| Suspicious form | +10 |
| URL entropy > 4.5 | +8 |
| DNS issues | +6 |
| Proxy/anonymizer hosting (geolocation จริง) | +10 |
| Favicon ตรงกับ official site (byte-identical) | +15 |
| Geolocation risk score (scaled) | สูงสุด +8 |
| Historical/registration risk (WHOIS จริง) | สูงสุด +6 |

**เกณฑ์ label:**
- 🚨 **Phishing**: คะแนน ≥ 85
- ⚠️ **Suspicious**: คะแนน 60–84
- ✅ **Benign**: คะแนน < 60

โดเมนที่เข้าเว็บไม่ได้จริง (liveness fail) จะไม่ถูกคิดคะแนนเลย — ถูกตัดออกจากผลตั้งแต่ก่อนเข้าขั้นตอนนี้

**v1.5 — Redirect-off-host ไม่ใช่ signal บวกคะแนนอีกต่อไป**: โดเมนที่ redirect
ออกไป host อื่น (affiliate bounce, parking marketplace, ad network) ไม่ได้
serve เนื้อหาแอบอ้างแบรนด์ด้วยตัวเอง จึง **ตัดออกจากผลลัพธ์ทั้งหมดตั้งแต่ก่อน
เข้าขั้นตอนให้คะแนน** แทนที่จะให้ +18 คะแนนแล้วขึ้น label ตามเดิม (v1.4)
ยกเว้น redirect ไปยัง official brand domain เอง ซึ่งถือว่าปกติและยังคงถูกนำ
มาคิดคะแนนต่อ

## 🚀 การติดตั้ง

### ข้อกำหนดระบบ
- Python 3.7 หรือใหม่กว่า
- pip (Python package manager)
- เชื่อมต่ออินเทอร์เน็ต (เรียก DNS, HTTP, WHOIS/RDAP, ip-api.com, provider APIs)

### ขั้นตอนการติดตั้ง

1. **Clone repository**
```bash
git clone <repository-url>
cd "Phishing Detection"
```

2. **ติดตั้ง dependencies**
```bash
pip install -r requirements.txt
python -m playwright install chromium
```

3. **ตั้งค่า API Keys** สร้างไฟล์ `.env` ในโฟลเดอร์หลัก:
```env
VT_API_KEY=your_virustotal_api_key
SAFE_BROWSING_API_KEY=your_google_safe_browsing_api_key
OTX_API_KEY=your_otx_api_key
URLSCAN_API_KEY=your_urlscan_api_key
PHISHTANK_API_KEY=your_phishtank_key
IPQS_API_KEY=your_ipqualityscore_key
THREATFOX_API_KEY=your_threatfox_key
```

> **หมายเหตุ**: API Keys เป็นตัวเลือกสำหรับแต่ละ provider — ถ้าไม่ใส่ provider ตัวนั้นจะ skip ตัวเอง (คืน `hit=False` พร้อม error message ใน details) ระบบโดยรวมยังทำงานได้ปกติ ไม่ crash

ที่ลงทะเบียนขอ API key ฟรี:
- VirusTotal: https://www.virustotal.com/gui/join-us
- Google Safe Browsing: https://developers.google.com/safe-browsing/v4/get-started
- OTX: https://otx.alienvault.com/
- URLScan: https://urlscan.io/user/signup
- IPQualityScore: https://www.ipqualityscore.com/create-account
- ThreatFox (abuse.ch): https://auth.abuse.ch/
- PhishTank: ปิดรับลงทะเบียนคีย์ใหม่ชั่วคราว (Cisco Talos กำลัง revamp ระบบ) — ใช้แบบไม่มี key ไปก่อนได้

## 📖 วิธีการใช้งาน

### การรันโปรแกรม
```bash
python main.py
```
จากนั้นใส่ URL ของแบรนด์ที่ต้องการตรวจสอบ เช่น `https://paypal.com`

### ตัวอย่างผลลัพธ์ (console)
```
🚀 เริ่มต้นระบบตรวจจับเว็บไซต์ฟิชชิ่ง
🔗 กรุณาใส่ URL ของแบรนด์ที่ต้องการตรวจสอบ: https://paypal.com
🔍 กำลังดึงข้อมูลจากเว็บไซต์หลัก: paypal.com
✅ ดึงข้อมูลเว็บไซต์หลักเสร็จแล้ว
🔎 กำลังค้นหาโดเมนที่น่าสงสัยสำหรับ: paypal.com
📋 พบโดเมนที่น่าสงสัยทั้งหมด 30 โดเมน

  [1/N] ตรวจสอบ: paygpal.com
    🔑 สแกน login paths...
    🖼️ ตรวจสอบ favicon...
    🔀 ตรวจสอบ redirect...
    🔍 ตรวจสอบจาก security providers...
    🔬 กำลังวิเคราะห์ขั้นสูง...
    🤖 กำลังวิเคราะห์ด้วย Machine Learning...
    📊 คะแนน: 27 (Benign)
  [2/N] ตรวจสอบ: ...        ← N = จำนวนโดเมนที่ผ่าน liveness check เท่านั้น

📈 สรุปผลการตรวจสอบ:
   - โดเมนทั้งหมด: 30
   - ฟิชชิ่ง: 0
   - น่าสงสัย: 0
   - ปลอดภัย: 30
```

## 📁 โครงสร้างโปรเจค

```
Phishing Detection/
├── main.py                    # Orchestrator หลัก — รัน pipeline ทั้งหมด
├── requirements.txt           # Dependencies
├── .env                       # API Keys (สร้างเอง, ไม่ commit)
├── data/                      # ผลลัพธ์ที่บันทึก (JSON ต่อรอบการรัน)
└── src/
    ├── discovery.py            # ค้นหาโดเมน + geolocation/WHOIS/dark-web analysis
    ├── scoring.py               # compute_score_v2 (legacy) / compute_score_v3 (ใช้งานจริง)
    ├── advanced_analysis.py     # SSL/redirect/JS/form/DNS/visual analysis
    ├── heuristics.py            # keyword/form heuristics
    ├── ml_enhancement.py        # ML-based scoring
    ├── normalize.py             # normalize URL/domain
    ├── subdomains.py            # subdomain analysis
    ├── providers/                # Reputation providers (1 ไฟล์ต่อแหล่ง)
    │   ├── vt.py                  (VirusTotal)
    │   ├── safebrowsing.py        (Google Safe Browsing)
    │   ├── otx.py                 (AlienVault OTX)
    │   ├── urlscan.py             (URLScan)
    │   ├── openphish.py
    │   ├── urlhaus.py
    │   ├── phishstats.py
    │   ├── scumware.py
    │   ├── phishtank.py
    │   ├── ipqualityscore.py
    │   └── threatfox.py
    └── utils/
        ├── http.py               # fetch_text / fetch_json / post_json / post_form
        ├── text.py               # text processing utilities
        ├── login_scanner.py      # สแกน common login paths (รวม root) หา password field
        └── favicon.py            # favicon hash (Shodan-style mmh3) สำหรับเทียบ official
```

## 🔧 Dependencies (`requirements.txt`)
- **requests** — HTTP requests
- **tldextract** — แยก registrable domain จาก subdomain
- **idna** — แปลง IDN (internationalized domain name)
- **python-whois** — WHOIS lookup (อย่าใช้แพ็กเกจ `whois` เฉยๆ — คนละตัว ไม่มี `.whois()` method)
- **python-dotenv** — โหลด `.env`
- **beautifulsoup4** — parse HTML
- **lxml** — HTML parser สำหรับ BeautifulSoup (login scanner)
- **mmh3** — MurmurHash3 สำหรับ favicon hashing (Shodan-style)
- **dnspython** — DNS resolution (A/MX/TXT records)
- **dnstwist** — typo-permutation engine สำหรับ discovery (v1.5)
- **playwright** — headless Chromium สำหรับ JS-redirect detection และ
  SPA login-form fallback (v1.5) — หลัง `pip install` ต้องรัน
  `python -m playwright install chromium` เพิ่มด้วย

## 📊 รูปแบบผลลัพธ์ JSON

บันทึกที่ `data/results_<brand>_<YYYYmmdd_HHMMSS>.json`:

```json
{
  "brand": "paypal.com",
  "normalized_url": "https://paypal.com/",
  "candidates": [
    {
      "domain": "pqypal.com",
      "score": 46,
      "label": "Benign",
      "signals": {
        "reputation": [],
        "heuristics": ["form detected", "keyword:payment", "keyword:secure"],
        "domain_age_days": 7549
      },
      "evidence": {
        "title": "pqypal.com - For Sale",
        "resolved_ip": "64.176.195.8",
        "liveness": {
          "dns_resolves": true,
          "http_status": 200,
          "http_reachable": true,
          "fetch_error": null
        },
        "tls": { "issuer": [...], "not_before": "..." },
        "advanced_analysis": {
          "url_entropy": 3.6,
          "ssl_issues": false,
          "redirect_count": 0,
          "javascript_obfuscated": false,
          "suspicious_forms": false,
          "dns_suspicious": false,
          "visual_similarity": 0.0,
          "overall_suspicious_score": 0.17
        },
        "ml_analysis": {
          "ml_score": 0.15,
          "ml_label": "Low Risk",
          "feature_count": 57,
          "high_risk_features": []
        }
      }
    }
  ],
  "meta": {
    "discovery": {
      "target_domain": "paypal.com",
      "discovered_at": "...",
      "typo_variations": [...],
      "certificate_domains": [...],
      "urlscan_domains": [...],
      "dns_analysis": [
        {
          "domain": "pqypal.com",
          "dns_resolution": { "resolves": true, "ip_addresses": [...] },
          "similarity_analysis": { "similarity_score": 0.8, "risk_level": "LOW" },
          "historical_analysis": {
            "age_days": 7549,
            "registration_patterns": { "registrar": "...", "recent_registration": false },
            "historical_risk_score": 0,
            "whois_available": true
          },
          "geolocation_analysis": {
            "geolocation_data": [
              { "ip": "64.176.195.8", "country": "US", "city": "...",
                "hosting_provider": "...", "asn": "AS...",
                "is_proxy": false, "is_hosting": true }
            ],
            "geolocation_risk_score": 0
          }
        }
      ]
    },
    "summary": {
      "total_candidates": 30,
      "phishing": 0,
      "suspicious": 0,
      "benign": 30
    }
  }
}
```

## 📝 Changelog

### v1.5
- **Redirect detection แบบ hybrid** — เดิมตรวจแค่ HTTP 301/302 (`requests`)
  ทำให้พลาด affiliate/scam page ที่ redirect ผ่าน JavaScript delayed
  (`setTimeout` → `window.location.href`) หรือ `<meta refresh>` ตอนนี้ parse
  แบบ static (regex) ก่อน แล้ว fallback ไปเปิดด้วย headless browser จริง
  (Playwright) เฉพาะหน้าที่ดูน่าสงสัย (thin content + script-heavy) เพื่อจับ
  multi-hop bounce chain (typo-domain → URL shortener → affiliate)
- **Redirect-off-host เปลี่ยนจาก "บวกคะแนน" เป็น "ตัดออกจากผล"** — โดเมนที่
  redirect ไป host อื่น (ไม่ใช่ตัวเอง/ไม่ใช่ official brand) หรือไปยัง
  parking marketplace ไม่ถูกนำมาคิดคะแนนอีกต่อไป ตัดออกจากรายงานทั้งหมด
- **429 (rate-limited) ได้ retry พร้อม backoff** ก่อนตัดสินว่าโดเมนเข้าไม่ได้
  จริง (เคารพ `Retry-After` header ถ้ามี) กัน false-negative จากการ throttle
  ชั่วคราว
- **Form detection แม่นขึ้น** — เพิ่มสแกนหน้า root (`/`) เข้า login-path list
  (เดิมข้ามหน้าแรกไปเลย), เปลี่ยนจากตรวจ `"<form"` แบบ raw substring (false
  positive ได้จาก escaped text/comment) เป็น parse HTML จริงด้วย
  BeautifulSoup, เพิ่ม headless-browser fallback สำหรับฟอร์ม login ที่ render
  ด้วย JavaScript (SPA)
- **Empty/dead lander ถูกตัดออก** — หน้าที่ fetch สำเร็จ (200) แต่ไม่มีเนื้อหา
  ไม่มีฟอร์ม ไม่มี redirect ไม่ถูกนำมาคิดคะแนน
- **Discovery ใช้ dnstwist แทน permutation ที่เขียนเอง** — ครอบคลุมกว่าเดิม
  มาก (จากที่ generate ได้ราว 20 แบบต่อรอบแบบสุ่ม เป็นคัดจากรูปแบบทั้งหมด
  เกือบ 1,900 แบบ) และ deterministic (รันซ้ำได้ candidate ชุดเดิมทุกครั้ง
  ต่างจากเดิมที่สุ่มคนละชุด) ยังคง TLD variation และ keyword-combo ไว้ควบคู่

### v1.4
- **Homoglyph detection แม่นขึ้น** — ตรวจเฉพาะ digit ที่อยู่ในตำแหน่ง substitution จริง (`g00gle`, `paypa1`) ไม่ flag hostname ปกติ (`mail1`, `account1`, `web1`)
- **Weighted provider score** — `aggregate_provider_score()` รวม weight จาก 11 provider แทนแค่นับจำนวน hit ทำให้ VT detect 10 vendor = score สูงกว่า OTX pulse เบา
- **DNS Blocklist (Quad9 + Spamhaus DBL)** — ตรวจสอบผ่าน DNS โดยตรง ไม่ต้องใช้ API key เพิ่ม signal +20 คุณภาพสูง
- **Keyword density** — เปลี่ยนจาก "มีคำ phishing แม้แต่คำเดียว" เป็น ≥3 คำ + density ≥0.2% ลด false positive จาก navigation bar
- **Redirect tracking ไม่ fetch ซ้ำ** — `fetch_text()` return `final_url` หลัง redirect ตรวจ off-host redirect จาก fetch เดียวกัน ประหยัด 1 HTTP round-trip ต่อ candidate

### v1.3
- เพิ่ม Login Scanner, Favicon Hash, Redirect-Off-Host detection
- เพิ่ม PhishTank, IPQualityScore, ThreatFox providers
- WHOIS fallback เป็น RDAP สำหรับ TLD ที่ปฏิเสธ raw socket

### v1.2
- Initial release — pipeline พื้นฐาน, 7 providers, heuristics, discovery

## ⚠️ ข้อควรระวัง

1. **API Rate Limits**: บาง provider มี rate limit (เช่น ip-api.com 45 req/min, IPQS 5,000/เดือนแบบฟรี) — โดเมนจำนวนมากอาจโดน throttle นอกจากนี้เป้าหมายเอง (affiliate/scam network) ก็ throttle IP ที่สแกนซ้ำหลายรอบได้เช่นกัน
2. **False Positives/Negatives**: ระบบลดความเสี่ยงด้วย multi-source confirmation + liveness filter + parking-page detection แล้ว แต่ยังไม่มีตัวเลข accuracy/precision/recall ที่วัดจาก labeled dataset จริง — ควรตรวจผลลัพธ์ที่ label เป็น Suspicious/Phishing ด้วยคนอีกชั้นก่อนตัดสินใจ
3. **WHOIS ใช้ไม่ได้กับบาง TLD**: เช่น `.co.th` (THNIC ปฏิเสธ raw socket WHOIS) — ระบบ fallback ไป RDAP (HTTPS) อัตโนมัติ
4. **Legal Compliance**: ใช้เพื่อการป้องกันภัยคุกคามเท่านั้น ปฏิบัติตามกฎหมายที่เกี่ยวข้องกับการสแกนโดเมน/เว็บไซต์ของผู้อื่น
5. **Network Access**: ต้องเข้าถึงอินเทอร์เน็ตตลอดการรัน (DNS, HTTP, provider API ทั้งหมด)
6. **Redirect-off-host candidate ไม่ปรากฏในรายงาน (v1.5)**: โดเมนที่ redirect
   ออกไป host อื่น (เช่น bounce ไปเว็บพนัน/affiliate) จะถูกตัดออกจากผลลัพธ์
   ทั้งหมด ไม่ขึ้นเป็นแถวในรายงานเลย แม้จะเป็นสัญญาณ phishing ที่ชัดเจนก็ตาม
   — เป็นการตัดสินใจของทีม ให้ตรวจ console log ระหว่างรัน (`⏭️ ตัดออก`)
   หากต้องการเห็นรายการที่ถูกตัด

## 🤝 การมีส่วนร่วม

หากต้องการมีส่วนร่วมในการพัฒนาระบบ:
1. Fork repository
2. สร้าง feature branch
3. ทำตาม pattern เดิมของ provider (`src/providers/*.py`) เมื่อเพิ่ม reputation source ใหม่ — คืนผลรูปแบบ `{"name", "category", "hit", "weight", "details"}` เสมอ ห้าม throw exception ออกจาก function
4. Commit การเปลี่ยนแปลง
5. สร้าง Pull Request

## 📄 License

โปรเจคนี้อยู่ภายใต้ MIT License

## 📞 การติดต่อ

หากมีคำถามหรือต้องการความช่วยเหลือ สามารถติดต่อได้ผ่าน GitHub Issues

---

**หมายเหตุ**: ระบบนี้พัฒนาขึ้นเพื่อการป้องกันภัยคุกคามทางไซเบอร์เท่านั้น กรุณาใช้อย่างมีความรับผิดชอบและปฏิบัติตามกฎหมายที่เกี่ยวข้อง
#   G a m e P r o j e c t s o s e c u r e  
 #   G a m e S o s e c u r e  
 