สคริปต์ซ้อมเดโมและเล่าปากเปล่า (SOC Live Demo Playbook)

คู่มือสำหรับเดินเรื่องเดโมหน้าจอให้พี่เลี้ยง (Mentor) ดูแบบกระชับ 3–5 นาที ไม่ต้องใช้สไลด์ — เน้นเปิด VS Code + หน้าเว็บ SOC Command Center โชว์ของจริงทีละขั้น

เตรียมความพร้อมก่อนเริ่ม 1 นาที

เปิด VS Code ที่โฟลเดอร์ C:\Phishing-Detection- และเปิด Terminal

เช็กว่ามีไฟล์ผลสแกนเก่าอย่างน้อย 2–3 แบรนด์ใน data/ (เช่น kasikornbank.com, krungthai.com, netflix.com) เพื่อไม่ต้องเสียเวลารอสแกนสดนาน

รันคำสั่งเปิดหน้าเว็บเตรียมไว้เลย:

.\.venv\Scripts\Activate.ps1
python web_dashboard.py

ลำดับการเล่าและโชว์หน้าจอ (3–5 นาที)

ช่วงที่ 1: ภาพรวม Pipeline เดิม + สิ่งที่อัปเกรดเพิ่ม (45 วินาที)

พูดประมาณนี้: "จากระบบเดิมที่รับโดเมนเข้าไปหาโดเมนปลอมแล้วคิดคะแนน ผมไล่อ่าน Pipeline ทั้งหมดแล้วอัปเกรดเพิ่มให้ครบ 4 โจทย์หลักที่พี่ให้มาครับ คือ

จับโดเมนเลียนแบบให้แม่นขึ้น เช่น เปลี่ยนตัว i เป็นเลข 1 อย่าง netfl1x รวมถึงตัดโดเมนทางการออกเพื่อลด False Positive

ขยายให้รองรับเว็บไทย ทำฐานข้อมูลแบรนด์ไทยกว่า 40 แบรนด์ รองรับ .co.th / .ac.th / .go.th อ่านภาษาไทย และจับฟอร์มหลอกขอ OTP/PIN ภาษาไทยได้

สกัด IOC พร้อมใช้งานสำหรับทีม SOC ทั้ง Domain, URL, IP, SSL SHA-256, Favicon Hash แบบทำ Defang แล้ว ส่งออกเป็น CSV กับ Blocklist TXT ได้เลย

เช็กสถานะ HTTP จริง (GET / curl) แยกให้หมดตั้งแต่ 1xx–5xx ตรวจจับ Soft-404 และมีปุ่มตัดเว็บตาย 404 เหลือเฉพาะเว็บ 200 ที่ยังออนไลน์จริงครับ"

ช่วงที่ 2: โชว์หน้าเว็บ SOC Command Center (web_dashboard.py) (1.5 นาที)

เปิดเบราว์เซอร์ http://127.0.0.1:8080 แล้วคลิกโชว์ตามลำดับ:

แถบซ้าย (Scan & History):

ชี้ให้ดูช่องพิมพ์โดเมนสแกนเดี่ยว, ปุ่ม Quick-Scan แบรนด์ไทย (KBank, SCB, KTB, Shopee, Bitkub), และปุ่ม Batch Scan (targets.txt) ที่มี 77 โดเมนไทยพร้อมรัน

คลิกเลือกผลสแกนที่เตรียมไว้ (เช่น krungthai.com หรือ kasikornbank.com)

การ์ดสรุป + กราฟ SVG + ตัวกรอง HTTP:

ชี้ KPI ด้านบน (Phishing / Suspicious / Benign / IOCs) และกราฟแหล่งที่ตรวจพบ

กดปุ่มกรอง HTTP Status (2xx / 3xx / 4xx / 5xx) ให้ดูว่าคัดเฉพาะเว็บที่ตอบกลับ 200 OK ได้ทันที

ชี้ปุ่ม ✅ เช็ก 200 / ตัด 404 ด้านบน (เรียก src/check_live.py ไปยิงเช็กซ้ำและสร้างไฟล์ live_results_*.json ใหม่ให้เลย)

ตาราง IOC & Export:

ชี้ตาราง IOC ด้านบนที่มี Defanged Domain, HTTP Status, Country/ISP และ SSL SHA-256

ชี้ปุ่ม 📋 Blocklist, ⬇️ CSV, ⬇️ TXT, ⬇️ JSON สำหรับส่งต่อเข้า Firewall / SIEM

ช่วงที่ 3: โชว์ทีเด็ด Forensic Inspector — ครบ 3 ฟีเจอร์ SOC จริง! (1.5 นาที)

คลิกที่แถวโดเมนต้องสงสัย 1 แถวเพื่อเปิด Forensic Inspector Drawer ด้านขวา แล้วกดโชว์ทีละปุ่ม:

อธิบายหลักฐาน (Explainability):

ชี้ให้ดู Score Breakdown (ทำไมได้คะแนนเท่านี้), ผลจาก 11 Threat Intel Providers (เขียว/แดง), สัญญาณ Heuristics, SSL SHA-256 และภาพ Screenshot (ถ้ามี)

กดปุ่ม 🌐 Live GET / curl Probe:

โชว์ว่ายิงเช็กสดๆ ณ ตอนนี้ได้ทันที เห็น Status Code, เวลาตอบกลับ (ms), Redirect Chain, Page Title, Soft-404 และ HTTP Response Headers ครบทุกบรรทัด พร้อมปุ่ม Copy คำสั่ง curl เอาไปรันต่อใน Terminal ได้เลย

กดปุ่ม 🛡️ เพิ่มเข้า Whitelist:

โชว์ว่าถ้าเจอเว็บพาร์ตเนอร์หรือเว็บที่ยืนยันแล้วว่าปลอดภัย กดปุ่มเดียวจะบันทึกลง whitelist.txt ขึ้นป้าย 🛡️ WL และรอบหน้า main.py จะข้ามให้อัตโนมัติ ลดงาน False Positive ของทีม SOC

กดปุ่ม 🛡️ Whitelist (N) ด้านบนให้ดูหน้าจัดการเพิ่ม/ลบได้โดยไม่ต้องเปิด Notepad

กดปุ่ม 📧 สร้างอีเมล Takedown:

โชว์ว่ากดทีเดียวระบบดึง IOC, IP, ISP, HTTP Status ล่าสุด, SSL SHA-256 และ Provider ที่ตรวจเจอมาเขียนอีเมลแจ้งระงับเว็บให้เสร็จสรรพ สลับได้ทั้ง English (ส่ง Registrar / Hosting) และ ภาษาไทย (ส่ง ThaiCERT / ทีม SOC) พร้อมปุ่ม Copy หรือเปิดในแอปอีเมลทันที

ช่วงที่ 4: เปิด VS Code โชว์โครงสร้างโค้ดสั้นๆ (30 วินาที)

สลับไป VS Code ชี้แค่ 4 จุดพอ ไม่ต้องไล่ทุกบรรทัด:

main.py — คุม Pipeline หลัก, อ่าน whitelist.txt, สกัด/ส่งออก IOC, เทียบ IOC ใหม่ และแคปภาพ Playwright

web_dashboard.py — Pure Python stdlib (http.server + urllib.request) ไม่ต้องลงไลบรารีเพิ่ม

config/brands_th.json + src/thai_brands.py + src/similarity.py — ส่วนขยายแบรนด์ไทยและจับ Lookalike

src/check_live.py — สคริปต์เช็ก HTTP 200 / ตัด 404 รองรับ --use-curl

โพยตอบคำถามที่พี่เลี้ยงมักจะถาม (Q&A Cheat Sheet)

คำถามที่พี่อาจจะถาม

แนวตอบสั้นๆ ตรงประเด็น

"ทำไมต้องทำ Defang ([.], hxxps://)?"

"เพื่อป้องกันทีม SOC หรือผู้รับรายงานเผลอคลิกลิงก์ฟิชชิ่งโดยไม่ได้ตั้งใจเวลาส่งต่อในอีเมล, Ticket หรือแชตครับ"

"Soft-404 คืออะไร ทำไมเช็กแค่ Status 200 ไม่พอ?"

"เว็บปลอมหรือโฮสต์ฟรีบางเจ้า (เช่น GitHub Pages / Vercel) เวลาโดนลบไปแล้วจะยังตอบกลับ HTTP 200 OK แต่เนื้อหาข้างในเขียนว่า Page Not Found ครับ ระบบเลยตรวจทั้ง Status Code และสแกนข้อความหน้าเว็บคู่กันเพื่อตัดหน้าพวกนี้ออก"

"ถ้าเจอ False Positive เช่น โดเมนของบริษัทลูกหรือพาร์ตเนอร์ ทำยังไง?"

"กดปุ่ม เพิ่มเข้า Whitelist ในหน้า Dashboard ได้เลยครับ มันจะบันทึกลง whitelist.txt แล้วรอบหน้า main.py จะข้ามทั้งโดเมนหลักและ Subdomain ของโดเมนนั้นให้อัตโนมัติ"

"ตัว Dashboard ใช้ Flask หรือ FastAPI เหรอ ต้องลงอะไรเพิ่มไหม?"

"ใช้ Python Standard Library ล้วนๆ (http.server + urllib.request) ครับ ไม่ต้องลงแพ็กเกจเพิ่มเลย เพื่อให้เอาไปรันบนเครื่องทีม SOC เครื่องไหนก็ได้ง่ายที่สุด"

"API Key ใส่ไว้ตรงไหน ปลอดภัยไหม?"

"เก็บไว้ในไฟล์ .env ในเครื่องอย่างเดียว และตั้ง .gitignore กันไม่ให้หลุดขึ้น GitHub ครับ ถ้า API ไหนยังไม่มี Key ระบบก็จะข้ามตัวนั้นไปแบบไม่พัง"

"นอกจากสแกนทีละเว็บ ทำแบบ Automation ได้ไหม?"

"ได้ครับ มีโหมด python main.py --batch targets.txt สำหรับรันสแกนหลายแบรนด์รวดเดียว (ตั้ง Windows Task Scheduler รันทุกเช้าได้) และมี _diff_new_iocs() แยกเฉพาะโดเมนที่เพิ่งโผล่ใหม่ส่งแจ้งเตือนเข้า Telegram ครับ"