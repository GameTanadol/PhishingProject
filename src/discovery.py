"""
Domain Discovery Module
Advanced domain discovery and suspicious domain detection system

v1.7 = your latest discovery.py (Thai-market brands, ccTLD hyphen spoofing,
ASCII digit homoglyphs, free-hosting spoofing, CT/URLScan/feed brand search,
short-domain strategy, RDAP fallback) merged with:
  * src/similarity.py  - evidence-based, offline look-alike matcher
  * src/thai_brands.py - brand registry (config/brands_th.json) with official
                         and affiliated domains, aliases and Thai-script names
"""

import math
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import redirect_stderr
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import quote

import dns.resolver
import requests

from . import similarity as _sim
from .thai_brands import get_registry
from .utils.text import has_homoglyphs as context_has_homoglyphs


FREE_HOSTING_BASES: Tuple[str, ...] = (
    "web.app",
    "firebaseapp.com",
    "pages.dev",
    "netlify.app",
    "vercel.app",
    "workers.dev",
    "blogspot.com",
    "github.io",
)


def _extract_registrable(domain_or_url: str) -> Tuple[str, str, str]:
    """Return (domain_name, suffix, registrable_domain) lowercased.

    Uses the offline public-suffix snapshot bundled with tldextract
    (see similarity.py), so no suffix list is downloaded.
    """
    parts = _sim.split_domain((domain_or_url or "").strip().lower())
    return parts["label"], parts["suffix"], parts["registrable"]


def _is_official_or_subdomain(candidate: str, official_reg: str) -> bool:
    c = (candidate or "").lower().strip(".")
    o = (official_reg or "").lower().strip(".")
    return bool(c and o and (c == o or c.endswith(f".{o}")))


def _free_hosting_base(domain: str) -> Optional[str]:
    """Return the free-hosting platform the domain lives on, if any."""
    d = (domain or "").lower().strip(".")
    for base in FREE_HOSTING_BASES:
        if d == base or d.endswith(f".{base}"):
            return base
    return None


class DomainDiscovery:
    """Advanced domain discovery and analysis system."""

    def __init__(self, offline_mode: bool = False):
        # PHISH_OFFLINE=1 forces offline mode. In offline mode discovery does
        # NOT call crt.sh, urlscan, feeds, RDAP, WHOIS or ip-api.com. DNS
        # lookups of the generated candidates (and an HTTP probe of
        # free-hosting candidates) still happen: that is how a candidate is
        # confirmed to exist.
        self.offline_mode = (
            offline_mode or os.environ.get("PHISH_OFFLINE", "").strip() == "1"
        )
        self.registry = get_registry()
        self.feed_status: Dict[str, str] = {}
        self.session = requests.Session()
        self.session.headers.update(
            {
                "User-Agent": (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/124.0.0.0 Safari/537.36"
                ),
                "Accept-Language": "th-TH,th;q=0.9,en-US;q=0.8,en;q=0.7",
            }
        )

        # เรียง TLD ที่มิจฉาชีพไทยและสากลจดจริงขึ้นต้น เพื่อไม่ให้โดน quota ตัดทิ้ง
        self.common_tlds = [
            ".com", ".co.th", ".th", ".in.th", ".net", ".org",
            ".top", ".xyz", ".vip", ".shop", ".online", ".site",
            ".cc", ".co", ".info", ".app", ".io", ".me", ".biz",
            ".or.th", ".go.th", ".ac.th", ".net.th",
            ".tv", ".tk", ".ml", ".ga", ".cf",
        ]

        # คำผสมยอดฮิตทั้งไทยและสากล
        self.suspicious_keywords = [
            "th", "thai", "thailand", "login", "verify", "secure",
            "official", "online", "support", "service", "app", "pay",
            "account", "bank", "banking", "update", "confirm", "kyc",
            "otp", "claim", "refund", "vip", "signin", "portal",
            "help", "client", "customer", "member", "web", "mobile",
            "payment", "validate", "authenticate", "signup", "register",
            "recover", "reset", "unlock", "dashboard", "admin", "office",
            "mail", "email", "webmail", "user", "security", "safe",
            "trust", "verified", "urgent", "alert", "suspended", "locked",
        ]

        self.extended_tlds = [
            ".com", ".co.th", ".th", ".in.th", ".net", ".org",
            ".top", ".xyz", ".vip", ".shop", ".online", ".site",
            ".cc", ".co", ".info", ".app", ".io", ".me", ".biz",
            ".icu", ".club", ".live", ".store", ".click", ".link",
            ".website", ".cloud", ".digital", ".services", ".support",
            ".or.th", ".go.th", ".ac.th", ".net.th",
            ".tv", ".tk", ".ml", ".ga", ".cf",
        ]

        self.social_platforms = [
            "facebook.com", "twitter.com", "instagram.com", "linkedin.com",
            "youtube.com", "tiktok.com", "line.me", "telegram.org",
        ]

        self.phishing_patterns = [
            "th-", "thai-", "login-", "verify-", "secure-", "official-",
            "support-", "service-", "online-", "app-", "my-", "e-",
            "-th", "-thai", "-thailand", "-login", "-verify", "-secure",
            "-official", "-support", "-service", "-online", "-app",
            "-vip", "-pay", "-bank", "-help", "-kyc",
        ]

    _DNSTWIST_FUZZER_PRIORITY = [
        "homoglyph", "replacement", "insertion", "omission", "transposition",
        "repetition", "vowel-swap", "addition", "bitsquatting",
        "hyphenation", "plural", "various", "subdomain", "dictionary",
    ]

    # ------------------------------------------------------------------
    # Brand helpers (aliases now come from config/brands_th.json)
    # ------------------------------------------------------------------
    def _get_brand_aliases(self, domain: str) -> List[str]:
        """Aliases/abbreviations for the brand behind ``domain`` (config order)."""
        stem = _extract_registrable(domain)[0]
        profile = self.registry.profile_for(domain)
        return [a for a in profile["aliases"] if a and a != stem]

    def _mentions_brand(self, target_domain: str, domain: str) -> bool:
        """True when the domain's labels contain the brand or an alias (look-alike aware)."""
        profile = self.registry.profile_for(target_domain)
        parts = _sim.split_domain(domain)
        skel = _sim.skeleton(parts["subdomain"].replace(".", "") + parts["label"])
        return any(len(a) >= 3 and _sim.skeleton(a) in skel for a in profile["aliases"])

    # ------------------------------------------------------------------
    # Candidate generation
    # ------------------------------------------------------------------
    def _generate_ascii_homoglyphs(
        self, domain_name: str, tld: str, max_items: int = 16
    ) -> List[str]:
        """Generate deterministic ASCII digit/visual homoglyphs (e.g. netflix -> netfl1x)."""
        single_swaps = {
            "i": ("1", "l"),
            "l": ("1", "i"),
            "o": ("0",),
            "e": ("3",),
            "s": ("5",),
            "a": ("4",),
            "g": ("9",),
        }
        multi_swaps = (("m", "rn"), ("rn", "m"), ("w", "vv"), ("vv", "w"))

        out: List[str] = []
        seen: Set[str] = set()
        tlds = [tld] if tld == "com" else [tld, "com"]

        def _push(stem: str) -> None:
            if not stem or stem == domain_name:
                return
            for t in tlds:
                cand = f"{stem}.{t}".lower()
                if cand not in seen:
                    seen.add(cand)
                    out.append(cand)

        for idx, ch in enumerate(domain_name):
            for rep in single_swaps.get(ch, ()):
                _push(domain_name[:idx] + rep + domain_name[idx + 1:])
                if len(out) >= max_items:
                    return out[:max_items]

        for old, new in multi_swaps:
            if old in domain_name:
                _push(domain_name.replace(old, new, 1))
                if len(out) >= max_items:
                    return out[:max_items]

        return out[:max_items]

    def generate_typo_variations(
        self, domain: str, max_variations: int = 160
    ) -> List[str]:
        """Typosquats, ASCII digit homoglyphs, TLD swaps, Thai hyphen-TLD spoofs, keyword combos, aliases."""
        domain_name, tld, base_domain = _extract_registrable(domain)
        if not domain_name or not tld:
            return []

        is_short = len(domain_name) <= 4
        ordered: List[str] = []
        seen: Set[str] = set()

        def _add(candidate: str) -> None:
            candidate = candidate.lower().strip(".")
            if (
                candidate
                and not _is_official_or_subdomain(candidate, base_domain)
                and candidate not in seen
            ):
                seen.add(candidate)
                ordered.append(candidate)

        homoglyph_quota = 16
        if is_short:
            tld_quota, keyword_quota, alias_quota, hyphen_tld_quota = 14, 24, 16, 12
        else:
            tld_quota, keyword_quota, alias_quota, hyphen_tld_quota = 16, 18, 14, 8

        typo_cap = max(
            10,
            max_variations - homoglyph_quota - tld_quota
            - keyword_quota - alias_quota - hyphen_tld_quota,
        )

        # 1. Typos. dnstwist results are taken round-robin across fuzzers so a
        #    long name does not spend the whole quota on omissions/transpositions.
        typo_pool: List[str] = []
        try:
            if "dnstwist" not in sys.modules:
                with open(os.devnull, "w") as _devnull, redirect_stderr(_devnull):
                    import dnstwist
            else:
                import dnstwist

            fuzzer = dnstwist.Fuzzer(f"{domain_name}.{tld}")
            fuzzer.generate()
            by_fuzzer: Dict[str, List[str]] = {}
            for perm in fuzzer.domains:
                by_fuzzer.setdefault(perm["fuzzer"], []).append(perm["domain"])
            pools = [sorted(by_fuzzer.get(n, [])) for n in self._DNSTWIST_FUZZER_PRIORITY]
            depth = max((len(p) for p in pools), default=0)
            for i in range(depth):
                for pool in pools:
                    if i < len(pool):
                        typo_pool.append(pool[i])
        except Exception:
            # dnstwist unavailable: use the built-in single-edit fuzzer
            typo_pool = [f"{v}.{tld}" for v in _sim.fuzz_alias(domain_name)]

        for cand in typo_pool:
            if len(ordered) >= typo_cap:
                break
            _add(cand)

        # 2. ASCII digit/visual homoglyphs (netfl1x, kasik0rn, sh0pee always tested)
        for cand in self._generate_ascii_homoglyphs(domain_name, tld, homoglyph_quota):
            _add(cand)

        # 3. TLD variations (.co.th, .th, .in.th, .top, .xyz, .vip first)
        tld_added = 0
        for new_tld in self.common_tlds:
            if tld_added >= tld_quota:
                break
            if new_tld != f".{tld}":
                before = len(ordered)
                _add(f"{domain_name}.{new_tld[1:]}")
                tld_added += len(ordered) - before

        # 4. Thai ccTLD hyphen-spoofing (shopee-co-th.com, psu-ac-th.top)
        hyphen_added = 0
        tld_slug = tld.replace(".", "-")
        if "." in tld or tld == "th":
            for spoof_tld in ("com", "net", "org", "top", "xyz", "vip", "online", "site"):
                if hyphen_added >= hyphen_tld_quota:
                    break
                for cand in (
                    f"{domain_name}-{tld_slug}.{spoof_tld}",
                    f"{domain_name}.{tld_slug}.{spoof_tld}",
                ):
                    if hyphen_added >= hyphen_tld_quota:
                        break
                    before = len(ordered)
                    _add(cand)
                    hyphen_added += len(ordered) - before

        # 5. Keyword combos
        combo_tlds = [tld] if tld == "com" else [tld, "com", "top", "xyz"]
        kw_added = 0
        for keyword in self.suspicious_keywords[:10]:
            if kw_added >= keyword_quota:
                break
            for ctld in combo_tlds[:2]:
                for cand in (
                    f"{domain_name}-{keyword}.{ctld}",
                    f"{keyword}-{domain_name}.{ctld}",
                    f"{domain_name}{keyword}.{ctld}",
                    f"{keyword}{domain_name}.{ctld}",
                ):
                    if kw_added >= keyword_quota:
                        break
                    before = len(ordered)
                    _add(cand)
                    kw_added += len(ordered) - before

        # 6. Thai brand aliases
        alias_added = 0
        for alias in self._get_brand_aliases(domain):
            if alias_added >= alias_quota:
                break
            for cand in (
                f"{alias}.com",
                f"{alias}.co.th",
                f"{alias}-th.com",
                f"{alias}-login.com",
                f"{alias}-verify.com",
                f"{alias}-online.com",
                f"{alias}.top",
                f"{alias}.vip",
            ):
                if alias_added >= alias_quota:
                    break
                before = len(ordered)
                _add(cand)
                alias_added += len(ordered) - before

        return ordered[:max_variations]

    def generate_thai_brand_domains(self, domain: str, max_domains: int = 0) -> List[str]:
        """Alias x keyword x TLD x typo candidates from the local brand registry."""
        # THAI_MAX_CANDIDATES lowers/raises the cap (each candidate costs DNS lookups).
        max_domains = max_domains or int(os.environ.get("THAI_MAX_CANDIDATES", "300") or 300)
        try:
            return self.registry.generate_candidates(domain, max_candidates=max_domains)
        except Exception:
            return []

    def generate_free_hosting_domains(
        self, domain: str, max_domains: int = 64
    ) -> List[str]:
        """Free-hosting subdomain spoofs (Firebase, Cloudflare Pages, Netlify, Vercel, ...).

        Ordered so a truncated list still covers every stem (brand name, ccTLD
        slug, aliases) on every platform: bare names first, then "-login".
        """
        domain_name, tld, base_domain = _extract_registrable(domain)
        if not domain_name:
            return []

        stems = [domain_name]
        if "." in tld:
            stems.append(f"{domain_name}-{tld.replace('.', '-')}")
        for alias in self._get_brand_aliases(domain)[:2]:
            if alias not in stems:
                stems.append(alias)

        variations: List[str] = []
        seen: Set[str] = set()

        for form in ("{s}", "{s}-login", "{s}-verify"):
            for stem in stems:
                for host in FREE_HOSTING_BASES:
                    c = f"{form.format(s=stem)}.{host}".lower()
                    if c not in seen and not _is_official_or_subdomain(c, base_domain):
                        seen.add(c)
                        variations.append(c)
                        if len(variations) >= max_domains:
                            return variations
        return variations

    # ------------------------------------------------------------------
    # External / cached sources
    # ------------------------------------------------------------------
    def search_phishing_feeds(self, domain: str, limit: int = 20) -> List[Dict]:
        """Search cached OpenPhish & PhishStats feeds for hosts matching the brand or aliases.

        Never fails silently: ``self.feed_status`` records for each feed whether
        it was usable, so a missing helper function shows up in the results.
        """
        domain_name, _, official_reg = _extract_registrable(domain)
        self.feed_status = {}
        if not domain_name:
            return []

        terms = [t for t in ([domain_name] + self._get_brand_aliases(domain)) if len(t) >= 4]
        if not terms:
            self.feed_status = {"openphish": "skipped (brand name too short)", "phishstats": "skipped (brand name too short)"}
            return []

        found: Dict[str, Dict[str, Any]] = {}

        def _consume(source: str, host_map: Dict[str, Any], sample_of) -> None:
            for host, entries in host_map.items():
                if len(found) >= limit:
                    return
                if _is_official_or_subdomain(host, official_reg):
                    continue
                matched = next((t for t in terms if t in host), None)
                if matched and host not in found:
                    found[host] = {
                        "domain": host,
                        "source": source,
                        "matched_term": matched,
                        "sample_url": sample_of(entries),
                        "discovered_at": datetime.now().isoformat(),
                    }

        try:
            from .providers.openphish import _load_feed  # type: ignore

            cache, err = _load_feed()
            if err or not isinstance(cache, dict):
                self.feed_status["openphish"] = f"unavailable ({err or 'unexpected data'})"
            else:
                _consume(
                    "openphish_feed",
                    cache.get("host_map") or {},
                    lambda urls: (urls[0] if urls else ""),
                )
                self.feed_status["openphish"] = "ok"
        except Exception as e:
            self.feed_status["openphish"] = f"unavailable ({type(e).__name__}: {e})"

        try:
            from .providers.phishstats import _load_csv_fallback  # type: ignore

            by_host, err = _load_csv_fallback()
            if err or not isinstance(by_host, dict):
                self.feed_status["phishstats"] = f"unavailable ({err or 'unexpected data'})"
            else:
                _consume(
                    "phishstats_feed",
                    by_host,
                    lambda entries: (entries[0].get("url", "") if entries else ""),
                )
                self.feed_status["phishstats"] = "ok"
        except Exception as e:
            self.feed_status["phishstats"] = f"unavailable ({type(e).__name__}: {e})"

        return list(found.values())[:limit]

    def search_certificate_transparency(
        self, domain: str, days_back: int = 30
    ) -> List[Dict]:
        """Search Certificate Transparency logs (crt.sh) by brand stem + Thai aliases."""
        domain_name, _, official_reg = _extract_registrable(domain)
        if not domain_name:
            return []

        # '%psu%' matches thousands of unrelated names: short stems are searched
        # through their (longer) aliases only.
        search_terms = [domain_name] if len(domain_name) >= 4 else []
        for alias in self._get_brand_aliases(domain):
            if len(alias) >= 4 and alias not in search_terms and len(search_terms) < 3:
                search_terms.append(alias)
        if not search_terms:
            search_terms = [f"{domain_name}-"]

        found_map: Dict[str, Dict[str, Any]] = {}

        for term in search_terms:
            retry_delay = 2
            for attempt in range(2):
                try:
                    q = quote(f"%{term}%", safe="")
                    url = f"https://crt.sh/?q={q}&output=json"
                    response = self.session.get(url, timeout=25)
                    if response.status_code != 200:
                        if attempt == 0:
                            time.sleep(retry_delay)
                            retry_delay *= 2
                        continue

                    certificates = response.json()
                    if not isinstance(certificates, list):
                        break

                    for cert in certificates[:300]:
                        if not isinstance(cert, dict):
                            continue
                        name_value = cert.get("name_value") or ""
                        if not name_value:
                            continue
                        cert_id = cert.get("id")
                        issuer = cert.get("issuer_name", "Unknown")

                        for raw_d in name_value.split("\n"):
                            d = raw_d.strip().lower().lstrip("*.")
                            if not d or " " in d or "." not in d:
                                continue
                            if _is_official_or_subdomain(d, official_reg):
                                continue
                            if term.rstrip("-") not in d:
                                continue
                            if d not in found_map:
                                found_map[d] = {
                                    "domain": d,
                                    "source": "certificate_transparency",
                                    "matched_term": term,
                                    "discovered_at": datetime.now().isoformat(),
                                    "cert_id": cert_id,
                                    "issuer": issuer,
                                }
                    break
                except Exception:
                    if attempt == 0:
                        time.sleep(retry_delay)
                        retry_delay *= 2
                    continue

        return list(found_map.values())[:25]

    def search_urlscan(self, domain: str, limit: int = 20) -> List[Dict]:
        """Search URLScan.io for third-party lookalike domains matching the brand stem."""
        domain_name, _, official_reg = _extract_registrable(domain)
        if not domain_name:
            return []

        query = f"page.domain:*{domain_name}* AND NOT page.domain:{official_reg}"
        retry_delay = 2

        for attempt in range(3):
            try:
                url = f"https://urlscan.io/api/v1/search/?q={quote(query)}&size={limit}"
                response = self.session.get(url, timeout=25)
                if response.status_code == 200:
                    data = response.json()
                    results = []
                    seen_domains: Set[str] = set()

                    for entry in data.get("results", [])[:limit]:
                        task = entry.get("task") or {}
                        page = entry.get("page") or {}
                        cand_dom = str(page.get("domain") or "").strip().lower()
                        if not cand_dom or _is_official_or_subdomain(cand_dom, official_reg):
                            continue
                        if cand_dom in seen_domains:
                            continue
                        seen_domains.add(cand_dom)

                        verdicts = entry.get("verdicts") or {}
                        overall = verdicts.get("overall") if isinstance(verdicts, dict) else {}
                        is_mal = bool(
                            (overall or {}).get("malicious", False)
                            or verdicts.get("malicious", False)
                        )
                        results.append(
                            {
                                "domain": cand_dom,
                                "url": task.get("url", ""),
                                "source": "urlscan",
                                "discovered_at": datetime.now().isoformat(),
                                "title": page.get("title", ""),
                                "ip": page.get("ip", ""),
                                "country": page.get("country", ""),
                                "server": page.get("server", ""),
                                "malicious": is_mal,
                            }
                        )
                    return results
                # 429 / 4xx / 5xx: back off instead of re-asking immediately
                if attempt < 2:
                    time.sleep(retry_delay * (2 if response.status_code == 429 else 1))
                    retry_delay *= 2
            except Exception:
                if attempt < 2:
                    time.sleep(retry_delay)
                    retry_delay *= 2
                continue

        return []

    # ------------------------------------------------------------------
    # DNS / HTTP probing
    # ------------------------------------------------------------------
    def check_dns_resolution(self, domain: str) -> Dict:
        """Check if domain resolves via DNS with bounded resolver timeouts."""
        result: Dict[str, Any] = {
            "domain": domain,
            "resolves": False,
            "ip_addresses": [],
            "mx_records": [],
            "txt_records": [],
            "error": None,
        }

        try:
            resolver = dns.resolver.Resolver()
            resolver.timeout = 2.5
            resolver.lifetime = 4.0

            answers = resolver.resolve(domain, "A")
            result["ip_addresses"] = [str(rdata) for rdata in answers]
            result["resolves"] = bool(result["ip_addresses"])

            try:
                mx_answers = resolver.resolve(domain, "MX")
                result["mx_records"] = [str(rdata) for rdata in mx_answers]
            except Exception:
                pass

            try:
                txt_answers = resolver.resolve(domain, "TXT")
                result["txt_records"] = [str(rdata) for rdata in txt_answers]
            except Exception:
                pass
        except Exception as e:
            result["error"] = str(e)

        return result

    def _free_host_alive(self, domain: str) -> bool:
        """Free-hosting platforms usually answer DNS for *any* name, so a DNS hit
        proves nothing: only a site that really answers (HTTP < 400) counts."""
        for scheme in ("https", "http"):
            try:
                resp = self.session.get(
                    f"{scheme}://{domain}",
                    timeout=(3, 5),
                    allow_redirects=True,
                    stream=True,
                )
                code = resp.status_code
                resp.close()
                return 200 <= code < 400
            except Exception:
                continue
        return False

    def _resolve_and_probe(self, domain: str) -> Dict:
        info = self.check_dns_resolution(domain)
        if info.get("resolves") and _free_hosting_base(domain):
            info["http_alive"] = self._free_host_alive(domain)
        return info

    # ------------------------------------------------------------------
    # Similarity / scoring
    # ------------------------------------------------------------------
    def analyze_domain_similarity(
        self, original_domain: str, candidate_domain: str
    ) -> Dict:
        """Evidence-based, offline comparison of a candidate with the target brand.

        Keys are a superset of what the pipeline always used (similarity_score,
        edit_distance, has_homoglyphs, has_suspicious_keywords, risk_level,
        brand_embedded) plus match_type, matched_alias, evidence, is_official.
        """
        try:
            profile = self.registry.profile_for(original_domain)
            cand = (candidate_domain or "").lower().strip(".")
            base = _free_hosting_base(cand)

            if base:
                # the brand-bearing part is the platform subdomain
                host_part = cand[: -(len(base) + 1)] if cand != base else ""
                probe = (host_part.replace(".", "-") or "x") + ".com"
                res = _sim.analyze(
                    probe, profile["aliases"], profile["official"],
                    profile["thai_names"], self.registry.keywords,
                )
                res["free_hosting"] = base
                if res.get("match_type"):
                    res["match_type"] = f"free_hosting_{res['match_type']}"
                    res["risk_level"] = "HIGH"
                    res["similarity_score"] = max(res["similarity_score"], 0.9)
            else:
                res = _sim.analyze(
                    cand, profile["aliases"], profile["official"],
                    profile["thai_names"], self.registry.keywords,
                )

            res["brand_embedded"] = res.get("match_type") is not None
            return res
        except Exception:
            return self._legacy_similarity(original_domain, candidate_domain)

    def _legacy_similarity(self, original_domain: str, candidate_domain: str) -> Dict:
        """Last-resort fallback (whole-label edit distance) if the new engine fails."""
        orig = _extract_registrable(original_domain)[0] or original_domain.lower()
        cand = _extract_registrable(candidate_domain)[0] or candidate_domain.lower()
        dist = _sim.damerau_levenshtein(orig, cand)
        score = 1 - dist / max(len(orig), len(cand), 1)
        return {
            "similarity_score": round(score, 4),
            "edit_distance": dist,
            "brand_embedded": False,
            "has_homoglyphs": context_has_homoglyphs(candidate_domain),
            "has_suspicious_keywords": False,
            "risk_level": self._calculate_risk_level(score, False, False),
            "match_type": None,
            "is_official": False,
        }

    def _calculate_risk_level(
        self, similarity: float, has_homoglyphs: bool, has_suspicious_keywords: bool
    ) -> str:
        if similarity >= 0.85 and (has_homoglyphs or has_suspicious_keywords):
            return "HIGH"
        if similarity >= 0.75:
            return "MEDIUM"
        if similarity >= 0.55:
            return "LOW"
        return "MINIMAL"

    def _calculate_suspicious_score(
        self, dns_info: Dict, similarity_info: Dict
    ) -> int:
        score = 0
        similarity = similarity_info.get("similarity_score", 0)
        score += int(similarity * 40)

        if similarity_info.get("has_homoglyphs", False):
            score += 20
        if similarity_info.get("has_suspicious_keywords", False):
            score += 15
        if dns_info.get("resolves", False):
            score += 10

        edit_distance = similarity_info.get("edit_distance", 999)
        if edit_distance <= 2:
            score += 15
        elif edit_distance <= 4:
            score += 10
        elif edit_distance <= 6:
            score += 5

        return min(score, 100)

    def search_social_media_mentions(self, domain: str) -> List[Dict]:
        """No free, reliable social media search API integrated."""
        return []

    def generate_ai_domains(self, domain: str, max_domains: int = 20) -> List[str]:
        """Phonetic, brand-misspelling and keyboard-proximity variations."""
        variations: Set[str] = set()
        domain_name, tld, base_domain = _extract_registrable(domain)
        if not domain_name or not tld:
            return []

        phonetic_map = {
            "ph": "f", "f": "ph",
            "c": "k", "k": "c",
            "qu": "kw", "kw": "qu",
            "x": "ks", "ks": "x",
            "th": "t", "thai": "tai",
        }
        for old, new in phonetic_map.items():
            if old in domain_name:
                variations.add(f"{domain_name.replace(old, new)}.{tld}")

        misspellings = {
            "google": ["gogle", "googel", "goggle"],
            "microsoft": ["microsft", "microsof"],
            "facebook": ["facebok", "faceboook"],
            "amazon": ["amazom", "amazone", "amazn"],
            "apple": ["aple", "appel"],
            "youtube": ["youtub", "youtbe"],
            "kasikornbank": ["kasikornbnk", "kasikonbank", "kasikorn-bank", "kasikornbanks"],
            "krungthai": ["krungtai", "kungthai", "krung-thai", "krungthaibnk"],
            "bangkokbank": ["bangkokbnk", "bangkokkbank", "bangkok-bank"],
            "shopee": ["shope", "shopeee", "sh0pee", "shoppee"],
            "lazada": ["lazda", "lazadda", "lazadaa"],
            "truemoney": ["trumoney", "truemone", "true-money"],
        }
        for correct, misspelled_list in misspellings.items():
            if correct in domain_name:
                for misspelled in misspelled_list:
                    variations.add(f"{domain_name.replace(correct, misspelled)}.{tld}")

        keyboard_layout = {
            "q": ["w", "a"], "w": ["q", "e", "s"], "e": ["w", "r", "d"],
            "r": ["e", "t", "f"], "t": ["r", "y", "g"], "y": ["t", "u", "h"],
            "u": ["y", "i", "j"], "i": ["u", "o", "k"], "o": ["i", "p", "l"],
            "p": ["o", "l"], "a": ["q", "s", "z"], "s": ["a", "w", "d", "x"],
            "d": ["s", "e", "f", "c"], "f": ["d", "r", "g", "v"],
            "g": ["f", "t", "h", "b"], "h": ["g", "y", "j", "n"],
            "j": ["h", "u", "k", "m"], "k": ["j", "i", "l"],
            "l": ["k", "o", "p"], "z": ["a", "s", "x"], "x": ["z", "s", "c"],
            "c": ["x", "d", "v"], "v": ["c", "f", "b"], "b": ["v", "g", "n"],
            "n": ["b", "h", "m"], "m": ["n", "j", "k"],
        }
        for i, char in enumerate(domain_name):
            if char in keyboard_layout:
                for nearby_char in keyboard_layout[char]:
                    variations.add(
                        f"{domain_name[:i]}{nearby_char}{domain_name[i + 1:]}.{tld}"
                    )

        variations.discard(base_domain)
        return sorted(variations)[:max_domains]

    # ------------------------------------------------------------------
    # Registration age / geolocation (both skipped offline)
    # ------------------------------------------------------------------
    def _lookup_rdap(self, registrable: str) -> Tuple[Optional[int], Optional[str]]:
        """HTTPS RDAP fallback for TLDs where raw WHOIS fails (e.g., .co.th / .th)."""
        endpoints = [f"https://rdap.org/domain/{quote(registrable, safe='.')}"]
        if registrable.endswith(".th"):
            endpoints.insert(
                0, f"https://rdap.thains.co.th/domain/{quote(registrable, safe='.')}"
            )

        for ep in endpoints:
            try:
                resp = self.session.get(
                    ep,
                    headers={"Accept": "application/rdap+json, application/json"},
                    timeout=(3, 6),
                )
                if resp.status_code != 200:
                    continue
                data = resp.json()
                if not isinstance(data, dict):
                    continue

                age_days: Optional[int] = None
                for ev in data.get("events") or []:
                    if not isinstance(ev, dict):
                        continue
                    if str(ev.get("eventAction") or "").lower() == "registration":
                        raw_date = str(ev.get("eventDate") or "").strip()
                        if raw_date:
                            dt = datetime.fromisoformat(raw_date.replace("Z", "+00:00"))
                            if dt.tzinfo is None:
                                dt = dt.replace(tzinfo=timezone.utc)
                            days = (datetime.now(timezone.utc) - dt).days
                            if days >= 0:
                                age_days = days
                            break

                registrar: Optional[str] = None
                for ent in data.get("entities") or []:
                    if not isinstance(ent, dict):
                        continue
                    roles = [str(r).lower() for r in (ent.get("roles") or [])]
                    if "registrar" in roles:
                        vcard = ent.get("vcardArray")
                        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
                            for item in vcard[1]:
                                if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                                    registrar = str(item[3])
                                    break
                        if registrar:
                            break

                if age_days is not None or registrar:
                    return age_days, registrar
            except Exception:
                continue

        return None, None

    def analyze_domain_history(self, domain: str) -> Dict:
        """Registration age via WHOIS, with HTTPS RDAP fallback (.co.th etc.)."""
        _, _, registrable = _extract_registrable(domain)
        registrable = registrable or domain

        def _unavailable(source: str, **extra: Any) -> Dict[str, Any]:
            out: Dict[str, Any] = {
                "domain": registrable,
                "age_days": None,
                "registration_patterns": {},
                "historical_risk_score": 0,
                "whois_available": False,
                "source": source,
                "analysis_date": datetime.now().isoformat(),
            }
            out.update(extra)
            return out

        # The registrable domain of "psu.web.app" is web.app: its age and
        # registrar describe the platform (old, trusted), not the attacker.
        if _free_hosting_base(domain):
            return _unavailable("skipped_free_hosting", free_hosting=True)
        if self.offline_mode:
            return _unavailable("skipped_offline")

        age_days: Optional[int] = None
        registrar: Optional[str] = None
        source = "none"
        last_err: Optional[str] = None

        if not registrable.endswith(".th"):
            try:
                import whois  # python-whois

                whois_executor = ThreadPoolExecutor(max_workers=1)
                try:
                    w = whois_executor.submit(whois.whois, registrable).result(timeout=8)
                finally:
                    whois_executor.shutdown(wait=False)

                creation = getattr(w, "creation_date", None)
                if isinstance(creation, list):
                    creation = creation[0] if creation else None
                if creation is not None:
                    try:
                        created = creation.replace(tzinfo=None)
                        days = (datetime.now() - created).days
                        if days >= 0:
                            age_days = days
                    except Exception:
                        pass
                registrar = getattr(w, "registrar", None) or None
                if age_days is not None or registrar:
                    source = "whois"
            except Exception as e:
                last_err = str(e)

        if age_days is None:
            rdap_age, rdap_reg = self._lookup_rdap(registrable)
            if rdap_age is not None or rdap_reg:
                age_days = rdap_age if rdap_age is not None else age_days
                registrar = rdap_reg or registrar
                source = "rdap"

        if age_days is None and registrar is None:
            extra = {"error": last_err} if last_err else {}
            return _unavailable(source, **extra)

        recent_registration = age_days is not None and age_days < 30
        risk_factors = 3 if recent_registration else (1 if (age_days is not None and age_days < 90) else 0)

        return {
            "domain": registrable,
            "age_days": age_days,
            "registration_patterns": {
                "registrar": registrar,
                "recent_registration": recent_registration,
            },
            "historical_risk_score": min(risk_factors * 10, 100),
            "whois_available": True,
            "source": source,
            "analysis_date": datetime.now().isoformat(),
        }

    def analyze_geolocation(
        self, domain: str, ip_addresses: Optional[List[str]] = None
    ) -> Dict:
        """Geolocation/hosting info via ip-api.com (plain HTTP). Skipped offline."""
        if self.offline_mode:
            return {
                "domain": domain,
                "skipped": "offline_mode",
                "geolocation_risk_score": 0,
            }
        try:
            ips = ip_addresses
            if ips is None:
                dns_info = self.check_dns_resolution(domain)
                if not dns_info.get("resolves"):
                    return {
                        "domain": domain,
                        "error": "Domain does not resolve",
                        "geolocation_risk_score": 0,
                    }
                ips = dns_info.get("ip_addresses", [])

            if not ips:
                return {
                    "domain": domain,
                    "error": "No IP addresses found",
                    "geolocation_risk_score": 0,
                }

            geolocation_data = []
            for ip in ips[:3]:
                geo = {
                    "ip": ip,
                    "country": None,
                    "city": None,
                    "hosting_provider": None,
                    "asn": None,
                    "is_proxy": None,
                    "is_hosting": None,
                }
                try:
                    resp = self.session.get(
                        f"http://ip-api.com/json/{ip}",
                        params={
                            "fields": "status,country,countryCode,city,isp,as,proxy,hosting"
                        },
                        timeout=10,
                    )
                    j = resp.json()
                    if j.get("status") == "success":
                        geo["country"] = j.get("countryCode")
                        geo["city"] = j.get("city")
                        geo["hosting_provider"] = j.get("isp")
                        geo["asn"] = j.get("as")
                        geo["is_proxy"] = bool(j.get("proxy", False))
                        geo["is_hosting"] = bool(j.get("hosting", False))
                except Exception:
                    pass
                geolocation_data.append(geo)

            risk_factors = sum(3 for g in geolocation_data if g.get("is_proxy"))

            return {
                "domain": domain,
                "geolocation_data": geolocation_data,
                "geolocation_risk_score": min(risk_factors * 10, 100),
                "analysis_date": datetime.now().isoformat(),
            }
        except Exception as e:
            return {
                "domain": domain,
                "error": str(e),
                "geolocation_risk_score": 0,
            }

    def search_dark_web_mentions(self, domain: str) -> List[Dict]:
        """No free, reliable dark web monitoring source integrated."""
        return []

    # ------------------------------------------------------------------
    # More generators / ML-style scoring
    # ------------------------------------------------------------------
    def generate_advanced_patterns(self, domain: str) -> List[str]:
        """Advanced phishing patterns including Thai hyphen-TLD spoofs."""
        variations: Set[str] = set()
        domain_name, tld, base_domain = _extract_registrable(domain)
        if not domain_name or not tld:
            return []

        combo_tlds = [tld] if tld == "com" else [tld, "com"]

        for pattern in self.phishing_patterns:
            for ctld in combo_tlds:
                if pattern.startswith("-"):
                    variations.add(f"{domain_name}{pattern}.{ctld}")
                else:
                    variations.add(f"{pattern}{domain_name}.{ctld}")

        current_year = datetime.now().year
        for year in (current_year, current_year - 1):
            variations.add(f"{domain_name}{year}.{tld}")
            variations.add(f"{domain_name}-{year}.{tld}")

        common_affixes = [
            "th", "thai", "login", "verify", "secure", "online",
            "app", "mobile", "m", "pay", "portal", "support",
        ]
        for affix in common_affixes:
            variations.add(f"{affix}{domain_name}.{tld}")
            variations.add(f"{domain_name}{affix}.{tld}")

        for new_tld in self.extended_tlds:
            if new_tld != f".{tld}":
                variations.add(f"{domain_name}.{new_tld[1:]}")

        variations.discard(base_domain)
        return sorted(variations)[:40]

    def ml_phishing_detection(self, domain: str) -> Dict:
        """Feature-based domain risk scoring (uses context-aware homoglyph check)."""
        try:
            features = self._extract_ml_features(domain)
            ml_score = 0

            if features["domain_length"] > 22:
                ml_score += 10
            elif features["domain_length"] < 5:
                ml_score += 10

            if features["hyphen_count"] > 2:
                ml_score += 20
            elif features["hyphen_count"] > 0:
                ml_score += 5

            if features["digit_count"] > 3:
                ml_score += 15
            elif features["digit_count"] > 0:
                ml_score += 5

            if features["has_suspicious_tld"]:
                ml_score += 25
            if features["has_homoglyphs"]:
                ml_score += 20
            if features["subdomain_count"] > 2:
                ml_score += 10
            if features["has_suspicious_keywords"]:
                ml_score += 15
            if features["character_entropy"] > 4.0:
                ml_score += 10

            ml_score = min(ml_score, 100)
            confidence = "HIGH" if ml_score > 80 else ("MEDIUM" if ml_score > 60 else "LOW")

            return {
                "domain": domain,
                "ml_score": ml_score,
                "confidence": confidence,
                "features": features,
                "prediction": "PHISHING" if ml_score > 70 else "LEGITIMATE",
                "analysis_date": datetime.now().isoformat(),
            }
        except Exception as e:
            return {
                "domain": domain,
                "error": str(e),
                "ml_score": 0,
                "confidence": "LOW",
                "prediction": "UNKNOWN",
            }

    def _extract_ml_features(self, domain: str) -> Dict:
        suspicious_tlds = (
            ".tk", ".ml", ".ga", ".cf", ".click", ".download", ".top", ".xyz", ".vip", ".icu"
        )
        return {
            "domain_length": len(domain),
            "hyphen_count": domain.count("-"),
            "digit_count": sum(c.isdigit() for c in domain),
            "subdomain_count": domain.count("."),  # dots, including the TLD's
            "has_suspicious_tld": any(domain.lower().endswith(t) for t in suspicious_tlds),
            "has_homoglyphs": context_has_homoglyphs(domain),
            "has_suspicious_keywords": any(
                kw in domain.lower() for kw in ("secure", "verify", "update", "login", "confirm", "otp", "kyc")
            ),
            "character_entropy": self._calculate_entropy(domain),
            "vowel_ratio": sum(1 for c in domain.lower() if c in "aeiou") / len(domain) if domain else 0.0,
            "consonant_ratio": sum(1 for c in domain.lower() if c.isalpha() and c not in "aeiou") / len(domain) if domain else 0.0,
        }

    def _calculate_entropy(self, text: str) -> float:
        if not text:
            return 0.0
        char_freq: Dict[str, int] = {}
        for char in text:
            char_freq[char] = char_freq.get(char, 0) + 1
        entropy = 0.0
        n = len(text)
        for count in char_freq.values():
            p = count / n
            entropy -= p * math.log2(p)
        return entropy

    def generate_ml_enhanced_domains(self, domain: str) -> List[str]:
        """Targeted high-risk TLD and Thai/scam-pattern variations."""
        variations: Set[str] = set()
        domain_name, tld, base_domain = _extract_registrable(domain)
        if not domain_name or not tld:
            return []

        suspicious_tlds = [".top", ".xyz", ".vip", ".icu", ".shop", ".cc", ".click", ".tk", ".ml"]
        for new_tld in suspicious_tlds:
            variations.add(f"{domain_name}.{new_tld[1:]}")

        for suffix in ("24", "88", "99", "365", "th", "online", "vip"):
            variations.add(f"{domain_name}{suffix}.{tld}")
            variations.add(f"{domain_name}-{suffix}.{tld}")

        variations.discard(base_domain)
        return sorted(variations)[:20]

    # ------------------------------------------------------------------
    # Pipeline
    # ------------------------------------------------------------------
    def _pre_filter_domains(
        self,
        target_domain: str,
        domains: List[str],
        max_workers: int = 12,
        external_domains: Optional[Set[str]] = None,
    ) -> Tuple[List[str], Dict[str, Dict[str, Any]]]:
        """Keep candidates that resolve AND show concrete evidence of imitating the brand.

        Replaces the old rule (whole-label edit distance <= 5, or any keyword),
        which kept unrelated short names such as ps.ac.th for psu.ac.th.
        Domains found by CT/urlscan/feeds only need to mention the brand.
        """
        resolvable_domains: List[str] = []
        dns_cache: Dict[str, Dict[str, Any]] = {}
        _, _, official_reg = _extract_registrable(target_domain)
        external = external_domains or set()

        clean_list = [
            d.lower().strip(".")
            for d in dict.fromkeys(domains)
            if d and not _is_official_or_subdomain(d, official_reg)
        ]

        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            dns_futures = {
                executor.submit(self._resolve_and_probe, domain): domain
                for domain in clean_list
            }
            for future in as_completed(dns_futures):
                domain = dns_futures[future]
                try:
                    dns_result = future.result()
                    if not dns_result.get("resolves"):
                        continue
                    if _free_hosting_base(domain) and not dns_result.get("http_alive"):
                        continue  # wildcard DNS: name resolves but no site exists

                    similarity_info = self.analyze_domain_similarity(target_domain, domain)
                    if similarity_info.get("is_official"):
                        continue
                    keep = similarity_info.get("match_type") is not None
                    if not keep and domain in external:
                        keep = self._mentions_brand(target_domain, domain)
                    if keep:
                        resolvable_domains.append(domain)
                        dns_cache[domain] = dns_result
                except Exception:
                    pass

        return resolvable_domains, dns_cache

    def discover_suspicious_domains(
        self, target_domain: str, max_workers: int = 12
    ) -> Dict:
        """Main function to discover suspicious domains using all methods."""
        results: Dict[str, Any] = {
            "target_domain": target_domain,
            "discovered_at": datetime.now().isoformat(),
            "typo_variations": [],
            "thai_brand_patterns": [],
            "free_hosting_variations": [],
            "certificate_domains": [],
            "urlscan_domains": [],
            "feed_domains": [],
            "feed_status": {},
            "dns_analysis": [],
            "suspicious_domains": [],
            "summary": {
                "total_discovered": 0,
                "high_risk": 0,
                "medium_risk": 0,
                "low_risk": 0,
                "resolves": 0,
                "by_match_type": {},
            },
        }

        typo_variations = self.generate_typo_variations(target_domain)
        results["typo_variations"] = typo_variations

        ai_variations = self.generate_ai_domains(target_domain)
        results["ai_variations"] = ai_variations

        advanced_patterns = self.generate_advanced_patterns(target_domain)
        results["advanced_patterns"] = advanced_patterns

        ml_patterns = self.generate_ml_enhanced_domains(target_domain)
        results["ml_patterns"] = ml_patterns

        thai_patterns = self.generate_thai_brand_domains(target_domain)
        results["thai_brand_patterns"] = thai_patterns

        free_hosting_variations = self.generate_free_hosting_domains(target_domain)
        results["free_hosting_variations"] = free_hosting_variations

        if not self.offline_mode:
            try:
                results["certificate_domains"] = self.search_certificate_transparency(
                    target_domain
                )
            except Exception:
                results["certificate_domains"] = []
            try:
                results["urlscan_domains"] = self.search_urlscan(target_domain)
            except Exception:
                results["urlscan_domains"] = []
            try:
                results["feed_domains"] = self.search_phishing_feeds(target_domain)
            except Exception as e:
                results["feed_domains"] = []
                self.feed_status = {"error": f"{type(e).__name__}: {e}"}
            results["feed_status"] = dict(self.feed_status)

        results["social_media_mentions"] = self.search_social_media_mentions(target_domain)
        results["dark_web_mentions"] = self.search_dark_web_mentions(target_domain)

        external_domains: Set[str] = set()
        for key in ("certificate_domains", "urlscan_domains", "feed_domains"):
            external_domains.update(
                d["domain"] for d in results.get(key, []) if d.get("domain")
            )

        # รวม candidate ทั้งหมดแล้ว pre-filter ด้วย DNS จริงรอบเดียว
        all_candidates: List[str] = []
        for group in (
            typo_variations, ai_variations, advanced_patterns, ml_patterns,
            thai_patterns, free_hosting_variations, sorted(external_domains),
        ):
            all_candidates.extend(group)

        resolvable_domains, dns_cache = self._pre_filter_domains(
            target_domain, all_candidates, max_workers, external_domains
        )
        resolvable_domains = list(dict.fromkeys(resolvable_domains))

        if resolvable_domains:
            # Similarity is local and fast: compute it first and use it to put the
            # strongest candidates at the front, so the 25/35 slots for the slower
            # WHOIS / geolocation / ML steps go to the most suspicious domains
            # (the old order was whichever DNS answer arrived first).
            similarity_results = {
                d: self.analyze_domain_similarity(target_domain, d)
                for d in resolvable_domains
            }
            risk_rank = {"HIGH": 2, "MEDIUM": 1}
            resolvable_domains.sort(
                key=lambda d: (
                    -risk_rank.get(similarity_results[d].get("risk_level"), 0),
                    -similarity_results[d].get("similarity_score", 0),
                    d,
                )
            )

            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                historical_futures = {
                    executor.submit(self.analyze_domain_history, domain): domain
                    for domain in resolvable_domains[:25]
                }
                geolocation_futures = {
                    executor.submit(
                        self.analyze_geolocation,
                        domain,
                        (dns_cache.get(domain) or {}).get("ip_addresses"),
                    ): domain
                    for domain in resolvable_domains[:25]
                }
                ml_futures = {
                    executor.submit(self.ml_phishing_detection, domain): domain
                    for domain in resolvable_domains[:35]
                }

                historical_results = {}
                for future in as_completed(historical_futures):
                    dom = historical_futures[future]
                    try:
                        historical_results[dom] = future.result()
                    except Exception:
                        pass

                geolocation_results = {}
                for future in as_completed(geolocation_futures):
                    dom = geolocation_futures[future]
                    try:
                        geolocation_results[dom] = future.result()
                    except Exception:
                        pass

                ml_results = {}
                for future in as_completed(ml_futures):
                    dom = ml_futures[future]
                    try:
                        ml_results[dom] = future.result()
                    except Exception:
                        pass

            by_match: Dict[str, int] = {}
            for domain in resolvable_domains:
                dns_info = dns_cache.get(
                    domain,
                    {
                        "domain": domain,
                        "resolves": True,
                        "ip_addresses": [],
                        "mx_records": [],
                        "txt_records": [],
                    },
                )
                similarity_info = similarity_results.get(domain, {})
                historical_info = historical_results.get(domain, {})
                geolocation_info = geolocation_results.get(domain, {})
                ml_info = ml_results.get(domain, {})

                base_score = self._calculate_suspicious_score(dns_info, similarity_info)
                historical_score = historical_info.get("historical_risk_score", 0)
                geolocation_score = geolocation_info.get("geolocation_risk_score", 0)
                ml_score = ml_info.get("ml_score", 0)

                enhanced_score = int(
                    (base_score * 0.3)
                    + (historical_score * 0.2)
                    + (geolocation_score * 0.2)
                    + (ml_score * 0.3)
                )

                domain_analysis = {
                    "domain": domain,
                    "dns_resolution": dns_info,
                    "similarity_analysis": similarity_info,
                    "historical_analysis": historical_info,
                    "geolocation_analysis": geolocation_info,
                    "ml_analysis": ml_info,
                    "risk_level": similarity_info.get("risk_level", "MINIMAL"),
                    "suspicious_score": enhanced_score,
                    "base_score": base_score,
                    "historical_score": historical_score,
                    "geolocation_score": geolocation_score,
                    "ml_score": ml_score,
                }

                results["dns_analysis"].append(domain_analysis)

                match_type = similarity_info.get("match_type")
                if match_type:
                    results["suspicious_domains"].append(domain_analysis)
                    by_match[match_type] = by_match.get(match_type, 0) + 1
                    risk_level = similarity_info.get("risk_level", "MINIMAL")
                    if risk_level == "HIGH":
                        results["summary"]["high_risk"] += 1
                    elif risk_level == "MEDIUM":
                        results["summary"]["medium_risk"] += 1
                    elif risk_level == "LOW":
                        results["summary"]["low_risk"] += 1
            results["summary"]["by_match_type"] = by_match

        results["summary"]["total_discovered"] = len(resolvable_domains)
        results["summary"]["resolves"] = len(resolvable_domains)
        return results


def discover_domains(target_domain: str, offline_mode: bool = False) -> Dict:
    """Convenience function to discover suspicious domains."""
    discovery = DomainDiscovery(offline_mode=offline_mode)
    return discovery.discover_suspicious_domains(target_domain)


if __name__ == "__main__":
    target = "kasikornbank.com"
    results = discover_domains(target)

    print(f"\n🎯 Discovery Results for {target}:")
    print(f"Total discovered: {results['summary']['total_discovered']}")
    print(f"Suspicious domains: {len(results['suspicious_domains'])}")
    for feed, status in (results.get("feed_status") or {}).items():
        print(f"Feed {feed}: {status}")

    suspicious = sorted(
        results["suspicious_domains"],
        key=lambda x: x["suspicious_score"],
        reverse=True,
    )[:10]

    print("\n🚨 Top 10 Most Suspicious Domains:")
    for i, domain_info in enumerate(suspicious, 1):
        dom = domain_info["domain"]
        score = domain_info["suspicious_score"]
        risk = domain_info["risk_level"]
        resolves = "✅" if domain_info["dns_resolution"]["resolves"] else "❌"
        print(f"{i:2d}. {dom} (Score: {score}, Risk: {risk}, DNS: {resolves})")