import html as html_lib
import math
import re
from typing import List


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy of a string over its characters."""
    if not text:
        return 0.0
    freq = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    entropy = 0.0
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


# ใช้เฉพาะคู่ที่แทบไม่เกิดในคำปกติ (ตัด rn/cl/li ออกเพราะชนกับ kasikorn, online, cloud, line)
_SWAP_PAIRS = (
    ("vv", "w"),
)

_MIXED_RE = re.compile(r"[a-z]")
_DIGIT_HOMOGLYPH_RE = re.compile(r"[0135]")
_NON_ASCII_RE = re.compile(r"[^\x00-\x7f]")


def _label_has_digit_homoglyph(label: str) -> bool:
    """Return True if label mixes letters with confusable digits (0/1/3/5) suspiciously.

    Rules:
    - Label must contain BOTH letters and at least one confusable digit (0, 1, 3, 5).
    - Label must have >= 4 chars total and >= 3 letters (avoids short tokens like 'a1').
    - Sandwiched digits between letters are flagged (g00gle, kasik0rn, krun9 -> 0/1/3/5).
    - Trailing 0/1 after 5 alpha chars (e.g., paypa1) is flagged; avoids web1/api1/account1.
    """
    if not _MIXED_RE.search(label) or not _DIGIT_HOMOGLYPH_RE.search(label):
        return False
    if len(label) < 4:
        return False
    letters = _MIXED_RE.findall(label)
    if len(letters) < 3:
        return False
    for m in re.finditer(r"[0135]+", label):
        start, end = m.start(), m.end()
        before = label[start - 1] if start > 0 else ""
        after = label[end] if end < len(label) else ""
        if before.isalpha() and after.isalpha():
            return True
    if label and label[-1] in ("0", "1"):
        prefix = label[:-1]
        if prefix.isalpha() and len(prefix) == 5:
            return True
    return False


def has_homoglyphs(hostname: str) -> bool:
    """Context-aware homoglyph/typo check.

    Flags:
    - punycode label (xn--) or raw non-ASCII Unicode characters (IDN homoglyph)
    - confusable digits (0/1/3/5) sandwiched inside letters (g00gle, kasik0rn, paypa1)
    - 'vv' confusable for 'w'

    Does NOT flag normal words/labels like kasikornbank, online, cloud, web1, api1, account1.
    """
    if not hostname:
        return False
    host = hostname.lower().strip(".")
    if host.startswith("xn--") or ".xn--" in host:
        return True
    if _NON_ASCII_RE.search(host):
        return True
    for part in host.split("."):
        for seq, _ in _SWAP_PAIRS:
            if seq in part:
                return True
        if _label_has_digit_homoglyph(part):
            return True
    return False


_EN_KEYWORDS = (
    r"\b("
    r"login|log-in|signin|sign-in|verify|verification|otp|password|passcode|pin|"
    r"account|myaccount|bank|banking|wallet|secure|security|pay|payment|billing|invoice|"
    r"update|upgrade|reset|confirm|confirmation|unlock|suspend|suspended|restricted|"
    r"alert|warning|notice|urgent|action\s*required|kyc|refund|claim"
    r")\b"
)

# คำฟิชชิ่งภาษาไทย (ไม่ใช้ \b เพราะภาษาไทยไม่มีเว้นวรรคระหว่างคำ)
_TH_KEYWORDS = (
    r"(?:"
    r"เข้าสู่ระบบ|ลงชื่อเข้าใช้|ยืนยันตัวตน|ยืนยันข้อมูล|ยืนยันบัญชี|"
    r"รหัสผ่าน|รหัส\s*pin|รหัส\s*otp|รหัสยืนยัน|"
    r"บัญชีถูกระงับ|ระงับบัญชี|อายัดบัญชี|ปลดล็อกบัญชี|ตรวจสอบบัญชี|"
    r"อัปเดตข้อมูล|อัพเดตข้อมูล|แก้ไขข้อมูล|กรอกข้อมูล|"
    r"เลขบัตรประชาชน|บัตรประชาชน|เลขบัญชี|เลขหน้าบัตร|พร้อมเพย์|"
    r"ธนาคาร|โอนเงิน|สินเชื่อ|คืนเงิน|รับสิทธิ์|ลงทะเบียนรับสิทธิ์|"
    r"แจ้งเตือนด่วน|ดำเนินการด่วน|หมดอายุ|ถูกจำกัดสิทธิ์"
    r")"
)

KEYWORD_RE = re.compile(f"{_EN_KEYWORDS}|{_TH_KEYWORDS}", re.IGNORECASE)


def contains_keywords(text: str) -> bool:
    return bool(KEYWORD_RE.search(text or ""))


def strip_html(html: str) -> str:
    """Lightweight HTML tag stripper with entity unescaping (supports Thai text)."""
    if not html:
        return ""
    cleaned = re.sub(r"<!--.*?-->", " ", html, flags=re.DOTALL)
    cleaned = re.sub(
        r"<(script|style|noscript|svg)\b.*?>.*?</\1>",
        " ",
        cleaned,
        flags=re.IGNORECASE | re.DOTALL,
    )
    cleaned = re.sub(r"<[^>]+>", " ", cleaned)
    cleaned = html_lib.unescape(cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()


_EN_TOKEN_RE = re.compile(r"[a-zA-Z0-9]+")
_TH_RUN_RE = re.compile(r"[\u0E00-\u0E7F]+")


def tokenize_words(text: str) -> List[str]:
    """Tokenize English/alphanumeric words AND Thai text (via 3-grams) for similarity."""
    if not text:
        return []
    lower = text.lower()
    tokens: List[str] = [w for w in _EN_TOKEN_RE.findall(lower) if len(w) >= 3]

    # ตัดข้อความไทยเป็น 3-gram เพื่อให้ jaccard_similarity เทียบหน้าเว็บไทยได้แม่นยำโดยไม่ต้องลง pythainlp
    for run in _TH_RUN_RE.findall(text):
        n = len(run)
        if n < 3:
            continue
        if n <= 6:
            tokens.append(run)
        else:
            tokens.extend(run[i : i + 3] for i in range(n - 2))
    return tokens


def jaccard_similarity(a: set, b: set) -> float:
    if not a or not b:
        return 0.0
    inter = len(a & b)
    union = len(a | b)
    if union == 0:
        return 0.0
    return inter / union


def extract_title(html: str) -> str:
    """Extract the page <title> content with HTML entity unescaping."""
    if not html:
        return ""
    m = re.search(r"<title[^>]*>(.*?)</title>", html, flags=re.IGNORECASE | re.DOTALL)
    if not m:
        return ""
    title = re.sub(r"<[^>]+>", " ", m.group(1))
    title = html_lib.unescape(title)
    return re.sub(r"\s+", " ", title).strip()