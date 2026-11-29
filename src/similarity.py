"""
Offline, evidence-based look-alike domain similarity engine.

Provides:
- split_domain(domain_or_url): offline public-suffix domain splitter
- skeleton(text): Unicode/ASCII homoglyph canonicalizer
- damerau_levenshtein(a, b): optimal string alignment distance
- fuzz_alias(stem): single-edit typo generator fallback
- analyze(candidate, aliases, official_domains, thai_names, keywords):
    structured look-alike evaluation with match_type & evidence
"""

import re
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse

import tldextract

from .utils.text import has_homoglyphs as context_has_homoglyphs

# Offline public-suffix snapshot (never reaches out to the network)
_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

# Unicode + ASCII visual confusables -> canonical Latin letter
_CONFUSABLE_CHAR_MAP = str.maketrans(
    {
        # Digits / symbols commonly abused in typosquatting
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "6": "b",
        "7": "t",
        "9": "g",
        "@": "a",
        "$": "s",
        "|": "l",
        # Cyrillic confusables
        "а": "a",
        "е": "e",
        "і": "i",
        "о": "o",
        "р": "p",
        "с": "c",
        "у": "y",
        "х": "x",
        "ѕ": "s",
        "ј": "j",
        "к": "k",
        "м": "m",
        "н": "h",
        "т": "t",
        # Greek confusables
        "α": "a",
        "ε": "e",
        "ι": "i",
        "ο": "o",
        "ρ": "p",
        "ς": "c",
        "σ": "s",
        "τ": "t",
        "υ": "u",
        "χ": "x",
        "κ": "k",
        "ν": "v",
    }
)

_ASCII_HOMOGLYPH_RE = re.compile(r"[0135]")
_NON_ASCII_RE = re.compile(r"[^\x00-\x7f]")


def split_domain(domain_or_url: str) -> Dict[str, str]:
    """Split a URL or hostname using tldextract's bundled offline PSL snapshot."""
    raw = (domain_or_url or "").strip().lower()
    if "://" in raw:
        host = (urlparse(raw).hostname or "").strip(".")
    else:
        host = raw.split("/", 1)[0].split(":", 1)[0].strip(".")

    if not host:
        return {"subdomain": "", "label": "", "suffix": "", "registrable": ""}

    ext = _EXTRACTOR(host)
    label = (ext.domain or "").lower()
    suffix = (ext.suffix or "").lower()
    subdomain = (ext.subdomain or "").lower()
    registrable = (
        getattr(ext, "top_domain_under_public_suffix", "")
        or getattr(ext, "registered_domain", "")
        or (f"{label}.{suffix}" if label and suffix else host)
    ).lower()

    return {
        "subdomain": subdomain,
        "label": label,
        "suffix": suffix,
        "registrable": registrable,
    }


def skeleton(text: str) -> str:
    """Reduce Unicode/ASCII homoglyphs and multi-char swaps to a canonical ASCII skeleton."""
    s = (text or "").strip().lower()
    if not s:
        return ""
    s = s.translate(_CONFUSABLE_CHAR_MAP)
    s = s.replace("vv", "w").replace("rn", "m")
    # Collapse separators for embedded brand matching, keeping alphanumerics
    return re.sub(r"[^a-z0-9]", "", s)


def damerau_levenshtein(a: str, b: str) -> int:
    """Compute Damerau-Levenshtein (optimal string alignment) edit distance."""
    s1 = a or ""
    s2 = b or ""
    n, m = len(s1), len(s2)
    if n == 0:
        return m
    if m == 0:
        return n

    dp = [[0] * (m + 1) for _ in range(n + 1)]
    for i in range(n + 1):
        dp[i][0] = i
    for j in range(m + 1):
        dp[0][j] = j

    for i in range(1, n + 1):
        for j in range(1, m + 1):
            cost = 0 if s1[i - 1] == s2[j - 1] else 1
            dp[i][j] = min(
                dp[i - 1][j] + 1,      # deletion
                dp[i][j - 1] + 1,      # insertion
                dp[i - 1][j - 1] + cost,  # substitution
            )
            if (
                i > 1
                and j > 1
                and s1[i - 1] == s2[j - 2]
                and s1[i - 2] == s2[j - 1]
            ):
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + 1)  # transposition

    return dp[n][m]


def fuzz_alias(stem: str) -> List[str]:
    """Lightweight offline typo fuzzer fallback when dnstwist is unavailable."""
    s = (stem or "").strip().lower()
    if len(s) < 2:
        return []

    out: List[str] = []
    seen: Set[str] = {s}

    def _add(val: str) -> None:
        if val and val not in seen:
            seen.add(val)
            out.append(val)

    # 1. Omission
    for i in range(len(s)):
        _add(s[:i] + s[i + 1 :])

    # 2. Transposition
    for i in range(len(s) - 1):
        _add(s[:i] + s[i + 1] + s[i] + s[i + 2 :])

    # 3. Repetition
    for i in range(len(s)):
        _add(s[:i] + s[i] + s[i:])

    # 4. Common ASCII homoglyphs
    swaps = {"i": "1", "l": "1", "o": "0", "e": "3", "s": "5", "a": "4"}
    for i, ch in enumerate(s):
        if ch in swaps:
            _add(s[:i] + swaps[ch] + s[i + 1 :])

    return out


def _is_official_domain(registrable: str, official_domains: List[str]) -> bool:
    reg = (registrable or "").lower().strip(".")
    if not reg:
        return False
    for off in official_domains or []:
        o = (off or "").lower().strip(".")
        if reg == o or reg.endswith(f".{o}"):
            return True
    return False


def _decode_punycode_label(label: str) -> str:
    if not label.startswith("xn--"):
        return label
    try:
        return label.encode("ascii").decode("idna")
    except Exception:
        return label


def analyze(
    candidate: str,
    aliases: List[str],
    official_domains: List[str],
    thai_names: Optional[List[str]] = None,
    keywords: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Evaluate how strongly `candidate` imitates any brand alias."""
    parts = split_domain(candidate)
    registrable = parts["registrable"]
    cand_label = parts["label"]
    cand_sub = parts["subdomain"]
    cand_full = (candidate or "").lower().strip(".")

    if _is_official_domain(registrable, official_domains):
        return {
            "similarity_score": 1.0,
            "edit_distance": 0,
            "has_homoglyphs": False,
            "has_suspicious_keywords": False,
            "risk_level": "MINIMAL",
            "match_type": None,
            "matched_alias": None,
            "evidence": ["official_domain"],
            "is_official": True,
        }

    decoded_label = _decode_punycode_label(cand_label)
    cand_skel = skeleton(decoded_label)
    cand_sub_skel = skeleton(cand_sub)
    combined_skel = cand_sub_skel + cand_skel

    norm_aliases = [
        a.lower().strip()
        for a in (aliases or [])
        if a and len(a.strip()) >= 2
    ]
    kw_list = [k.lower().strip() for k in (keywords or []) if k and len(k.strip()) >= 2]

    best_dist = 999
    best_sim = 0.0
    matched_alias: Optional[str] = None
    match_type: Optional[str] = None
    evidence: List[str] = []

    has_idn_homo = (
        "xn--" in cand_full
        or bool(_NON_ASCII_RE.search(decoded_label))
    )
    has_homo = has_idn_homo or context_has_homoglyphs(cand_full)

    # 1. Exact / homoglyph skeleton match on label or subdomain+label
    for alias in norm_aliases:
        alias_clean = re.sub(r"[^a-z0-9]", "", alias)
        alias_skel = skeleton(alias)
        if not alias_clean:
            continue

        if cand_skel == alias_skel and cand_label != alias_clean:
            best_dist = min(best_dist, damerau_levenshtein(cand_label, alias_clean))
            best_sim = max(best_sim, 0.96)
            matched_alias = alias
            match_type = "idn_homoglyph" if has_idn_homo else "homoglyph"
            evidence.append(f"skeleton_match:{alias}")
            break

        if cand_label == alias_clean:
            # Exact brand name on a different TLD (e.g. kasikornbank.top or shopee.xyz)
            best_dist = 0
            best_sim = max(best_sim, 0.92)
            matched_alias = alias
            match_type = "tld_swap"
            evidence.append(f"exact_label_other_tld:{alias}")
            break

    # 2. Suspicious keyword check (excluding words already inside the alias itself)
    found_keywords = [
        kw
        for kw in kw_list
        if kw in cand_full and not any(kw in a for a in norm_aliases)
    ]
    has_kw = bool(found_keywords)

    # 3. Embedded brand or alias + keyword / ccTLD-slug match
    if match_type is None:
        for alias in norm_aliases:
            alias_skel = skeleton(alias)
            # หลีกเลี่ยง false match จากชื่อย่อสั้น <= 3 ตัวอักษรที่ไปปะปนในคำอื่นโดยไม่มีตัวคั่น
            if len(alias_skel) <= 3:
                token_pattern = rf"(?:^|[-_.]){re.escape(alias_skel)}(?:$|[-_.])"
                matched_here = bool(
                    re.search(token_pattern, f"{cand_sub}.{cand_label}")
                )
            else:
                matched_here = alias_skel in combined_skel

            if matched_here:
                matched_alias = alias
                best_dist = min(
                    best_dist,
                    damerau_levenshtein(cand_label, re.sub(r"[^a-z0-9]", "", alias)),
                )
                if has_kw:
                    match_type = "alias_keyword"
                    best_sim = max(best_sim, 0.88)
                    evidence.append(f"embedded:{alias}+kw:{','.join(found_keywords[:3])}")
                else:
                    match_type = "brand_embedded"
                    best_sim = max(best_sim, 0.80)
                    evidence.append(f"embedded:{alias}")
                break

    # 4. Typo / Damerau-Levenshtein edit distance check
    if match_type is None:
        for alias in norm_aliases:
            alias_clean = re.sub(r"[^a-z0-9]", "", alias)
            if len(alias_clean) < 3:
                continue
            dist = damerau_levenshtein(cand_label, alias_clean)
            max_len = max(len(cand_label), len(alias_clean), 1)
            sim = 1.0 - (dist / max_len)

            # เกณฑ์กัน noise: ชื่อสั้น (<=4) ยอมให้ผิดได้ 1 ตัว; ชื่อยาว ยอมให้ผิดได้ 1-2 ตัว
            allowed_dist = 1 if len(alias_clean) <= 5 else 2
            if dist <= allowed_dist and sim >= 0.65:
                if sim > best_sim:
                    best_sim = sim
                    best_dist = dist
                    matched_alias = alias
                    match_type = "typo"
                    evidence = [f"typo:{alias}(d={dist})"]

    # Calculate final fallback edit distance if nothing matched strongly
    if best_dist == 999 and norm_aliases:
        primary = re.sub(r"[^a-z0-9]", "", norm_aliases[0])
        best_dist = damerau_levenshtein(cand_label, primary)
        best_sim = max(0.0, 1.0 - (best_dist / max(len(cand_label), len(primary), 1)))

    if match_type in ("idn_homoglyph", "homoglyph", "alias_keyword") or (
        best_sim >= 0.85 and (has_homo or has_kw)
    ):
        risk_level = "HIGH"
    elif match_type in ("tld_swap", "brand_embedded", "typo") or best_sim >= 0.75:
        risk_level = "MEDIUM"
    elif best_sim >= 0.55:
        risk_level = "LOW"
    else:
        risk_level = "MINIMAL"

    return {
        "similarity_score": round(min(1.0, max(0.0, best_sim)), 4),
        "edit_distance": int(best_dist),
        "has_homoglyphs": bool(has_homo),
        "has_suspicious_keywords": bool(has_kw),
        "risk_level": risk_level,
        "match_type": match_type,
        "matched_alias": matched_alias,
        "evidence": evidence,
        "is_official": False,
    }