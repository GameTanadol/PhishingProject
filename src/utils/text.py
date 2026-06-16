import math
import re
from typing import Iterable


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy of a string over its characters."""
    if not text:
        return 0.0
    # Frequency of characters
    freq = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    entropy = 0.0
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


SUSPICIOUS_SEQ: Iterable[str] = (
    "rn",  # can resemble 'm'
    "vv",  # can resemble 'w'
)

SUSPICIOUS_CHARS: Iterable[str] = (
    "0",  # zero looks like 'o'
    "o",
    "O",
    "l",  # lowercase L looks like 'I'
    "I",
    "1",  # one looks like 'l'
)


def has_homoglyphs(hostname: str) -> bool:
    """Very simple homoglyph/typo suspicion check.

    Flags if:
    - punycode (xn--) is present
    - contains suspicious sequences like 'rn', 'vv'
    - contains digits/letters known to be swapped: 0/O, l/I/1
    """
    if not hostname:
        return False
    host = hostname.lower()
    if host.startswith("xn--") or ".xn--" in host:
        return True
    for seq in SUSPICIOUS_SEQ:
        if seq in host:
            return True
    # if any of the suspicious characters appears adjacent to letters, flag
    for ch in SUSPICIOUS_CHARS:
        if ch in host:
            return True
    return False


KEYWORD_RE = re.compile(
    r"\b("
    r"login|log-in|signin|sign-in|verify|verification|otp|password|passcode|pin|"
    r"account|myaccount|bank|banking|wallet|secure|security|pay|payment|billing|invoice|"
    r"update|upgrade|reset|confirm|confirmation|unlock|suspend|suspended|restricted|"
    r"alert|warning|notice|urgent|action\s*required"
    r")\b",
    re.IGNORECASE,
)


def contains_keywords(text: str) -> bool:
    return bool(KEYWORD_RE.search(text or ""))


def strip_html(html: str) -> str:
    """Very lightweight HTML tag stripper for text similarity."""
    if not html:
        return ""
    # Remove script/style content
    no_script = re.sub(r"<script.*?>.*?</script>", " ", html, flags=re.IGNORECASE | re.DOTALL)
    no_style = re.sub(r"<style.*?>.*?</style>", " ", no_script, flags=re.IGNORECASE | re.DOTALL)
    # Remove all tags
    text = re.sub(r"<[^>]+>", " ", no_style)
    # Collapse whitespace
    return re.sub(r"\s+", " ", text).strip()


def tokenize_words(text: str):
    """Tokenize text into lowercase words, dropping very short tokens."""
    if not text:
        return []
    words = re.findall(r"[a-zA-Z0-9]+", text.lower())
    return [w for w in words if len(w) >= 3]


def jaccard_similarity(a: set, b: set) -> float:
    if not a or not b:
        return 0.0
    inter = len(a & b)
    union = len(a | b)
    if union == 0:
        return 0.0
    return inter / union


def extract_title(html: str) -> str:
    """Extract the page <title> content (best-effort)."""
    if not html:
        return ""
    m = re.search(r"<title[^>]*>(.*?)</title>", html, flags=re.IGNORECASE | re.DOTALL)
    if not m:
        return ""
    title = m.group(1)
    # Strip any HTML tags within title
    title = re.sub(r"<[^>]+>", " ", title)
    return re.sub(r"\s+", " ", title).strip()
