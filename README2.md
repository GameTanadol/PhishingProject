Phishing Detection & SOC Command Center

ระบบตรวจจับเว็บไซต์ฟิชชิ่ง (Phishing) เชิงรุกสำหรับทีม SOC / Blue Team ใช้ค้นหาโดเมนปลอมที่เลียนแบบแบรนด์เป้าหมาย (ทั้งแบรนด์สากลและแบรนด์ไทย) ประเมินความเสี่ยงแบบหลายมิติผ่านฐานข้อมูลภัยคุกคาม 11 แหล่ง ตรวจสอบสถานะ HTTP จริงแบบ GET / curl, สกัด IOC (Indicators of Compromise) พร้อมใช้งาน และจัดการทั้งหมดผ่านหน้าเว็บ SOC Command Center (web_dashboard.py) ในเครื่องได้ทันที

ความสามารถหลักและจุดที่อัปเกรด

SOC Command Center (web_dashboard.py — Pure Python ไม่ต้องลงไลบรารีเพิ่ม):

สแกนเดี่ยว, กด Quick-Scan แบรนด์ไทย หรือรัน Batch Scan จาก targets.txt (77 โดเมนไทย) พร้อมดู Log แบบเรียลไทม์

กราฟ SVG สรุปสัดส่วนความเสี่ยงและแหล่งที่มา (Discovery Sources) ทำงานได้แม้ไม่มีอินเทอร์เน็ต

Forensic Inspector Drawer: คลิกแถวโดเมนใดก็ได้เพื่อเจาะลึก score_breakdown, ผลตรวจ 11 Providers, สัญญาณ Heuristics, SSL SHA-256, ML/Visual Score และภาพ Screenshot

Live Single-Domain GET / curl Probe + HTTP Response Headers Viewer: ยิงเช็กสถานะเว็บสดๆ จากใน Drawer ดู Status Code, Latency (ms), Redirect Chain, Page Title, Soft-404, Response Headers ครบทุกบรรทัด พร้อมปุ่ม Copy คำสั่ง curl

One-Click Takedown Report Generator: สร้างอีเมลแจ้งระงับเว็บฟิชชิ่ง (Takedown / Abuse) อัตโนมัติทั้ง ภาษาอังกฤษ (Registrar / Hosting) และ ภาษาไทย (ThaiCERT / ทีม SOC) ดึงข้อมูล IOC, IP, ISP, SSL SHA-256 และ Threat Intel ที่ตรวจเจอมาใส่ให้ครบ พร้อมปุ่มคัดลอกหรือเปิดในแอปอีเมลทันที

จัดการ Whitelist (whitelist.txt): กดเพิ่ม/ลบโดเมนปลอดภัยหรือพาร์ตเนอร์ได้จากหน้าเว็บโดยตรง พร้อมป้าย 🛡️ WL และข้ามอัตโนมัติใน main.py รอบถัดไป

กรองสถานะ HTTP (1xx / 2xx / 3xx / 4xx / 5xx / N/A), ค้นหาประวัติ, ลบรายงาน, ส่งออก CSV/TXT/JSON/PDF และสลับ 4 ธีมสี + โหมดสว่าง/มืด

รองรับแบรนด์ไทยและโดเมนไทย (config/brands_th.json, src/thai_brands.py, targets.txt): ครอบคลุมธนาคาร บริษัทชั้นนำ มหาวิทยาลัย อีคอมเมิร์ซ ค่ายมือถือ กระเป๋าเงินดิจิทัล และหน่วยงานรัฐในไทยกว่า 40 แบรนด์ รวมถึงนามสกุล .co.th, .ac.th, .go.th, .in.th, .th และการอ่านภาษาไทย (UTF-8 / TIS-620)

ตรวจจับโดเมนคล้ายและตัวเลขแทนตัวอักษร (src/similarity.py, src/discovery.py): จับโดเมนเลียนแบบแบบออฟไลน์ เช่น เปลี่ยน i เป็น 1 (netfl1x), ตัวอักษรคล้าย (Homoglyphs), เว็บโฮสต์ฟรี (.web.app, .pages.dev, .vercel.app ฯลฯ) และตัดโดเมนทางการออกเพื่อลด False Positive

ตรวจสอบสถานะ HTTP จริงและตัดหน้าเสีย (main.py, src/check_live.py): แยกคลาส HTTP 1xx–5xx, ตรวจจับ Soft-404, และมีสคริปต์ check_live.py (รองรับทั้ง HTTP GET และ --use-curl) สำหรับคัดกรองเฉพาะเว็บที่ยังออนไลน์ (200 OK) และตัดเว็บตาย/404 ออก

ตรวจสอบผ่านฐานข้อมูลภัยคุกคาม 11 แหล่ง (src/providers/): VirusTotal, Google Safe Browsing, AlienVault OTX, URLhaus, OpenPhish, PhishStats, SCUMWARE, PhishTank, IPQualityScore, ThreatFox และ URLScan พร้อม DNS Blocklist (Quad9 / Spamhaus DBL) และอายุโดเมนผ่าน WHOIS/RDAP

สกัดและส่งออก IOC + เทียบของใหม่ + แคปหลักฐาน (main.py): ส่งออก Domain, URL, IP, SSL SHA-256, Favicon Hash พร้อม ASN / ISP / Country และ Defang (hxxps://, [.]), เทียบผลกับรอบก่อนเพื่อแยกเฉพาะ IOC ใหม่ (data/ioc_new_*.txt), แคปภาพหน้าจอ Phishing ที่ยังออนไลน์อัตโนมัติด้วย Playwright (data/screenshots/), และแจ้งเตือนเข้า Telegram (Optional)

โครงสร้างโปรเจกต์

โฟลเดอร์ / ไฟล์

หน้าที่หลัก

web_dashboard.py

หน้าเว็บ SOC Command Center (http://127.0.0.1:8080) รวมสแกน, กราฟ, Live Probe, Whitelist และ Takedown Generator

main.py

ไฟล์หลักควบคุม Pipeline ทั้งหมด, ข้ามโดเมนใน whitelist.txt, สกัด/ส่งออก IOC, แคปภาพหลักฐาน, Batch Scan และแจ้งเตือน Telegram

src/check_live.py

สคริปต์เช็กสถานะ HTTP GET / curl ย้อนหลัง คัดเฉพาะเว็บ 200 OK ที่ยังออนไลน์และตัด 404 / Soft-404 ออก

targets.txt

รายชื่อ 77 โดเมนหลักของไทย (9 หมวด) สำหรับรันโหมด Batch Scan

whitelist.txt

รายชื่อโดเมนปลอดภัย/พาร์ตเนอร์ที่จะถูกข้ามอัตโนมัติเวลาสแกน (สร้างและแก้ไขผ่านหน้าเว็บได้)

config/brands_th.json

ฐานข้อมูลแบรนด์ไทย ชื่อพ้อง (Aliases) คีย์เวิร์ด และโดเมนทางการ

src/thai_brands.py

ตัวโหลดฐานข้อมูลแบรนด์ไทยและสร้างชุดโดเมนต้องสงสัยฝั่งไทย

src/similarity.py

ตัววิเคราะห์ความคล้ายของโดเมนและจับตัวอักษร/ตัวเลขเลียนแบบ

src/discovery.py

ค้นหาและคัดกรองโดเมนต้องสงสัย (DNS, CT Logs, Feeds, Free Hosting)

src/providers/

โมดูลเชื่อมต่อฐานข้อมูล Threat Intelligence ทั้ง 11 แหล่ง

src/utils/

เครื่องมือช่วยดึงหน้าเว็บภาษาไทย, สแกนหน้า Login/OTP, ดึง Favicon และจัดการข้อความ

src/scoring.py

สูตรคำนวณคะแนนความเสี่ยงและจัดระดับ (Phishing, Suspicious, Benign)

data/

โฟลเดอร์เก็บไฟล์รายงาน JSON, IOC CSV, Blocklist TXT, Live Results และ Screenshots

การติดตั้งและการตั้งค่า (Windows PowerShell)

เข้าโฟลเดอร์โปรเจกต์ สร้างและเปิดใช้งาน Virtual Environment:

python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

(หากขึ้น error เรื่อง ExecutionPolicy ให้รัน Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass ก่อนเปิด .venv)

สร้างไฟล์ .env ที่หน้าแรกของโปรเจกต์เพื่อใส่ API Key ที่ต้องการใช้งาน (ตัวไหนยังไม่มีสามารถเว้นว่างได้ ระบบจะข้ามให้อัตโนมัติ และ ห้าม commit ไฟล์ .env ขึ้น GitHub):

VT_API_KEY=
OTX_API_KEY=
SAFE_BROWSING_API_KEY=
URLSCAN_API_KEY=
PHISHTANK_API_KEY=
IPQS_API_KEY=
THREATFOX_API_KEY=

# สำหรับเปิดแจ้งเตือน IOC เข้า Telegram (ไม่บังคับ)
TELEGRAM_BOT_TOKEN=
TELEGRAM_CHAT_ID=

วิธีใช้งาน

1. เปิดหน้าเว็บ SOC Command Center (แนะนำ)

python web_dashboard.py

เบราว์เซอร์จะเปิดอัตโนมัติที่ http://127.0.0.1:8080 สามารถพิมพ์โดเมนสแกนเดี่ยว, กด Quick-Scan, สแกน Batch, เช็ก Live 200/404, ยิง Live GET/curl Probe, จัดการ Whitelist และสร้างอีเมล Takedown ได้ครบในหน้าเดียว

2. รันผ่าน Command Line (main.py & check_live.py)

# สแกนแบบพิมพ์ชื่อโดเมนทีละเว็บ
python main.py

# สแกนโดเมนเดี่ยวแบบส่งพารามิเตอร์
python main.py --domain kasikornbank.com

# สแกนแบบ Batch หลายแบรนด์พร้อมกัน
python main.py --batch targets.txt

# เช็กสถานะ HTTP 200 / ตัด 404 ย้อนหลังจากไฟล์รายงาน (เพิ่ม --use-curl เพื่อใช้ curl.exe)
python src/check_live.py data/results_krungthai.com_20261202.json --use-curl

ไฟล์ผลลัพธ์ที่ได้ในโฟลเดอร์ data/

results_<domain>_<timestamp>.json — รายงานผลฉบับเต็ม รวมหลักฐานทุกตัว, score_breakdown, whitelisted_skipped และหมวด "iocs"

ioc_<domain>_<timestamp>.csv — ตาราง IOC พร้อมเปิดใน Excel หรือนำเข้า SIEM (รวมคอลัมน์ http_status, defanged, asn, isp, country, tls_sha256)

ioc_<domain>_<timestamp>_blocklist.txt — รายการ Domain, IP, URL และ SSL SHA-256 สำหรับนำไปทำ Blocklist บน Firewall / Proxy

ioc_new_<domain>_<timestamp>.txt — รายการโดเมนเสี่ยงที่เพิ่งโผล่ใหม่เมื่อเทียบกับรอบสแกนก่อนหน้า

live_results_<...>.json / .csv — ผลหลังผ่านการเช็กสถานะสดด้วย check_live.py (คัดเฉพาะเว็บที่ยังออนไลน์จริง)

screenshots/ — ภาพหลักฐานหน้าเว็บ Phishing ที่ตอบกลับ HTTP 200