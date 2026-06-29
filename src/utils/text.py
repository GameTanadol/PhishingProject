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


_SWAP_PAIRS = (
    ("rn", "m"),
    ("vv", "w"),
    ("cl", "d"),
    ("li", "h"),
)

_MIXED_RE = re.compile(r"[a-z]")
_DIGIT_01_RE = re.compile(r"[01]")


def _label_has_digit_homoglyph(label: str) -> bool:
    """Return True if label mixes letters with 0/1 in a suspicious way.

    Rules:
    - Label must contain BOTH letters and at least one 0 or 1.
    - Label must have >= 4 chars total (avoids short tokens like 'a1').
    - A leading or trailing digit is only suspicious when the rest of the
      label is 3+ letters (e.g. 'paypa1' yes, 'web1' no, 'api1' no).
    """
    if not _MIXED_RE.search(label) or not _DIGIT_01_RE.search(label):
        return False
    if len(label) < 4:
        return False
    letters = _MIXED_RE.findall(label)
    if len(letters) < 3:
        return False
    # If a run of 0/1 digits is sandwiched between letters, flag (g00gle, faceb00k)
    for m in re.finditer(r"[01]+", label):
        start, end = m.start(), m.end()
        before = label[start - 1] if start > 0 else ""
        after = label[end] if end < len(label) else ""
        if before.isalpha() and after.isalpha():
            return True
    # Trailing 0/1 after exactly 4-5 alpha chars: paypa1 (5), binance→b1nance edge.
    # Longer prefixes (account1, support1) are too ambiguous — skip.
    if label and _DIGIT_01_RE.search(label[-1]):
        prefix = label[:-1]
        if prefix.isalpha() and len(prefix) == 5:
            return True
    return False


def has_homoglyphs(hostname: str) -> bool:
    """Context-aware homoglyph/typo check.

    Flags:
    - punycode label (xn--) — IDN homoglyph attack
    - digits 0/1 mixed with letters in suspicious position (g00gle, paypa1)
    - confusable sequences that produce a different word (rn->m, vv->w)

    Does NOT flag normal numeric labels: web1, api1, mail2, account1.
    """
    if not hostname:
        return False
    host = hostname.lower()
    if host.startswith("xn--") or ".xn--" in host:
        return True
    for part in host.split("."):
        for seq, _ in _SWAP_PAIRS:
            if seq in part:
                return True
        if _label_has_digit_homoglyph(part):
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
