"""
Domain Discovery Module
Advanced domain discovery and suspicious domain detection system
"""

import os
import re
import sys
import time
import random
import math
import requests
import dns.resolver
from typing import List, Dict, Set, Optional, Tuple, Any
from urllib.parse import urlparse
from datetime import datetime, timedelta
from contextlib import redirect_stderr
import tldextract
from concurrent.futures import ThreadPoolExecutor, as_completed


class DomainDiscovery:
    """Advanced domain discovery and analysis system"""
    
    def __init__(self, offline_mode: bool = False):
        self.offline_mode = offline_mode
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
        
        # Common TLDs for typo squatting (includes Thai ccTLDs — brands
        # scanned here are frequently Thai-market targets)
        self.common_tlds = [
            '.com', '.net', '.org', '.info', '.biz', '.co', '.io', '.me',
            '.tv', '.cc', '.tk', '.ml', '.ga', '.cf', '.top', '.xyz',
            '.co.th', '.in.th', '.ac.th', '.go.th', '.or.th', '.net.th', '.th'
        ]
        
        # Suspicious keywords commonly used in phishing
        self.suspicious_keywords = [
            'login', 'secure', 'verify', 'account', 'bank', 'payment',
            'update', 'confirm', 'validate', 'authenticate', 'signin',
            'signup', 'register', 'recover', 'reset', 'unlock', 'support',
            'help', 'service', 'portal', 'dashboard', 'admin', 'office',
            'mail', 'email', 'webmail', 'client', 'customer', 'user'
        ]
        
        # Character substitution patterns for homoglyphs
        self.homoglyph_map = {
            'a': ['@', '4', 'а', 'α', 'а'],  # Latin a, @, 4, Cyrillic а, Greek α
            'e': ['3', 'е', 'ε', 'е'],       # Latin e, 3, Cyrillic е, Greek ε
            'i': ['1', 'l', '|', 'і', 'ι', 'ι'],  # Latin i, 1, l, |, Cyrillic і, Greek ι
            'o': ['0', 'о', 'ο', 'о'],       # Latin o, 0, Cyrillic о, Greek ο
            's': ['5', '$', 'ѕ', 'ς', 'σ'],  # Latin s, 5, $, Cyrillic ѕ, Greek ς/σ
            't': ['7', 'т', 'τ'],       # Latin t, 7, Cyrillic т, Greek τ
            'b': ['6', 'ь', 'β'],       # Latin b, 6, Cyrillic ь, Greek β
            'g': ['9', 'ɡ', 'γ'],       # Latin g, 9, Cyrillic ɡ, Greek γ
            'l': ['1', '|', 'l', 'ι'],  # Latin l, 1, |, Greek ι
            'm': ['rn', 'м', 'μ'],      # Latin m, rn, Cyrillic м, Greek μ
            'n': ['и', 'η'],            # Latin n, Cyrillic и, Greek η
            'p': ['р', 'ρ'],            # Latin p, Cyrillic р, Greek ρ
            'c': ['с', 'ς'],            # Latin c, Cyrillic с, Greek ς
            'x': ['х', 'χ'],            # Latin x, Cyrillic х, Greek χ
            'y': ['у', 'υ'],            # Latin y, Cyrillic у, Greek υ
            'u': ['μ', 'υ'],            # Latin u, Greek μ/υ
            'w': ['ω', 'ш'],            # Latin w, Greek ω, Cyrillic ш
            'v': ['ν', 'υ'],            # Latin v, Greek ν/υ
            'h': ['η', 'н'],            # Latin h, Greek η, Cyrillic н
            'k': ['κ', 'к'],            # Latin k, Greek κ, Cyrillic к
            'z': ['ζ', 'з'],            # Latin z, Greek ζ, Cyrillic з
            'f': ['φ', 'ф'],            # Latin f, Greek φ, Cyrillic ф
            'd': ['δ', 'д'],            # Latin d, Greek δ, Cyrillic д
            'r': ['ρ', 'р'],            # Latin r, Greek ρ, Cyrillic р
            'j': ['ι', 'ј'],            # Latin j, Greek ι, Cyrillic ј
            'q': ['φ', 'ч'],            # Latin q, Greek φ, Cyrillic ч
        }
        
        # Extended suspicious keywords
        self.suspicious_keywords = [
            'login', 'secure', 'verify', 'account', 'bank', 'payment',
            'update', 'confirm', 'validate', 'authenticate', 'signin',
            'signup', 'register', 'recover', 'reset', 'unlock', 'support',
            'help', 'service', 'portal', 'dashboard', 'admin', 'office',
            'mail', 'email', 'webmail', 'client', 'customer', 'user',
            'security', 'protection', 'safety', 'trust', 'official',
            'legitimate', 'authorized', 'certified', 'verified', 'safe',
            'urgent', 'important', 'critical', 'immediate', 'action',
            'required', 'mandatory', 'compulsory', 'necessary', 'essential',
            'suspended', 'blocked', 'locked', 'disabled', 'expired',
            'violation', 'breach', 'compromise', 'threat', 'alert',
            'warning', 'notice', 'notification', 'message', 'communication'
        ]
        
        # Additional TLDs for more comprehensive coverage
        self.extended_tlds = [
            '.com', '.net', '.org', '.info', '.biz', '.co', '.io', '.me',
            '.tv', '.cc', '.tk', '.ml', '.ga', '.cf', '.top', '.xyz',
            '.co.th', '.in.th', '.ac.th', '.go.th', '.or.th', '.net.th', '.th',
            '.online', '.site', '.website', '.store', '.shop', '.app',
            '.dev', '.tech', '.ai', '.cloud', '.host', '.space', '.world',
            '.global', '.international', '.services', '.solutions', '.systems',
            '.network', '.digital', '.online', '.web', '.internet', '.cyber',
            '.secure', '.safe', '.trust', '.official', '.legit', '.real',
            '.authentic', '.verified', '.certified', '.authorized', '.approved'
        ]
        
        # Social media platforms for cross-reference
        self.social_platforms = [
            'facebook.com', 'twitter.com', 'instagram.com', 'linkedin.com',
            'youtube.com', 'tiktok.com', 'snapchat.com', 'pinterest.com',
            'reddit.com', 'discord.com', 'telegram.org', 'whatsapp.com',
            'wechat.com', 'line.me', 'vk.com', 'ok.ru'
        ]
        
        # Common phishing patterns
        self.phishing_patterns = [
            'support-', 'help-', 'service-', 'customer-', 'client-',
            'secure-', 'safe-', 'protected-', 'verified-', 'official-',
            'legitimate-', 'authentic-', 'real-', 'genuine-', 'trusted-',
            '-support', '-help', '-service', '-customer', '-client',
            '-secure', '-safe', '-protected', '-verified', '-official',
            '-legitimate', '-authentic', '-real', '-genuine', '-trusted'
        ]

    # dnstwist fuzzer names ordered by how commonly attackers actually
    # register each class of typo (ASCII typos first — cheap to register and
    # what victims mistype; IDN punycode homoglyphs last — huge in number).
    _DNSTWIST_FUZZER_PRIORITY = [
        "omission", "transposition", "repetition", "vowel-swap",
        "replacement", "addition", "insertion", "bitsquatting",
        "hyphenation", "plural", "various", "subdomain", "dictionary",
        "homoglyph",
    ]

    def generate_typo_variations(self, domain: str, max_variations: int = 60) -> List[str]:
        """Generate typosquat candidates via dnstwist's permutation engine.

        dnstwist covers omission/transposition/bitsquatting/IDN-homoglyph
        etc. far more systematically than the previous hand-rolled loops,
        and iterating its output in a fixed priority order keeps runs
        deterministic (the old set-slice returned an arbitrary 20 every
        run). Keyword and TLD variants are appended separately — dnstwist
        only produces those with external dictionary/TLD files.
        """
        base_domain = domain.lower()
        ext = tldextract.extract(base_domain)
        domain_name = ext.domain
        tld = ext.suffix

        ordered: List[str] = []
        seen = set()

        def _add(candidate: str) -> None:
            candidate = candidate.lower().strip(".")
            if candidate and candidate != base_domain and candidate not in seen:
                seen.add(candidate)
                ordered.append(candidate)

        try:
            if "dnstwist" not in sys.modules:
                # dnstwist prints one line straight to stderr per missing
                # optional dependency (selenium/geoip/ssdeep/tlsh) at import
                # time — none of those are used here (no screenshot/geoip/
                # fuzzy-hash calls), so suppress the noise instead of
                # installing native-compiled libraries for nothing.
                with open(os.devnull, "w") as _devnull, redirect_stderr(_devnull):
                    import dnstwist
            else:
                import dnstwist

            fuzzer = dnstwist.Fuzzer(f"{domain_name}.{tld}")
            fuzzer.generate()
            by_fuzzer: Dict[str, List[str]] = {}
            for perm in fuzzer.domains:
                by_fuzzer.setdefault(perm["fuzzer"], []).append(perm["domain"])
            for name in self._DNSTWIST_FUZZER_PRIORITY:
                for cand in sorted(by_fuzzer.get(name, [])):
                    _add(cand)
        except Exception:
            # dnstwist unavailable — fall back to basic transposition/deletion
            for i in range(1, len(domain_name)):
                _add(f"{domain_name[:i]}{domain_name[i+1:]}.{tld}")
            for i in range(len(domain_name) - 1):
                chars = list(domain_name)
                chars[i], chars[i + 1] = chars[i + 1], chars[i]
                _add(f"{''.join(chars)}.{tld}")

        # dnstwist output alone can exceed the cap and starve the TLD/keyword
        # groups below — reserve them fixed slots so every class is always
        # represented in the final candidate list.
        tld_quota = min(10, max_variations // 6)
        keyword_quota = min(10, max_variations // 6)
        ordered = ordered[: max_variations - tld_quota - keyword_quota]
        seen = set(ordered)

        # TLD variations (dnstwist needs an external TLD file for these)
        tld_added = 0
        for new_tld in self.common_tlds:
            if tld_added >= tld_quota:
                break
            if new_tld != f".{tld}":
                before = len(ordered)
                _add(f"{domain_name}.{new_tld[1:]}")
                tld_added += len(ordered) - before

        # Suspicious-keyword combos (login-netflix.com, netflix-verify.com …)
        kw_added = 0
        for keyword in self.suspicious_keywords[:5]:
            if kw_added >= keyword_quota:
                break
            for cand in (
                f"{keyword}{domain_name}.{tld}",
                f"{domain_name}{keyword}.{tld}",
                f"{keyword}-{domain_name}.{tld}",
                f"{domain_name}-{keyword}.{tld}",
            ):
                if kw_added >= keyword_quota:
                    break
                before = len(ordered)
                _add(cand)
                kw_added += len(ordered) - before

        return ordered[:max_variations]



    def search_certificate_transparency(self, domain: str, days_back: int = 30) -> List[Dict]:
        """
        Search for domains using Certificate Transparency logs via crt.sh
        """
        max_retries = 3
        retry_delay = 2
        
        for attempt in range(max_retries):
            try:
                # Search crt.sh for certificates with longer timeout
                url = f"https://crt.sh/?q={domain}&output=json"
                response = self.session.get(url, timeout=30)  # Increased timeout
                
                if response.status_code == 200:
                    certificates = response.json()
                    domains = set()
                    
                    for cert in certificates:
                        # Extract domains from certificate
                        name_value = cert.get('name_value', '')
                        if name_value:
                            # Split by newlines and clean up
                            cert_domains = [d.strip().lower() for d in name_value.split('\n')]
                            domains.update(cert_domains)
                    
                    # Filter and format results
                    results = []
                    for d in domains:
                        if domain.lower() in d and d != domain.lower():
                            results.append({
                                'domain': d,
                                'source': 'certificate_transparency',
                                'discovered_at': datetime.now().isoformat(),
                                'cert_id': cert.get('id'),
                                'issuer': cert.get('issuer_name', 'Unknown')
                            })
                    
                    return results[:10]  # Limit results
                else:
                    pass
                    
            except requests.exceptions.Timeout:
                if attempt < max_retries - 1:
                    time.sleep(retry_delay)
                    retry_delay *= 2  # Exponential backoff
                continue
            except requests.exceptions.RequestException as e:
                if attempt < max_retries - 1:
                    time.sleep(retry_delay)
                    retry_delay *= 2
                continue
            except Exception as e:
                if attempt < max_retries - 1:
                    time.sleep(retry_delay)
                    retry_delay *= 2
                continue
        
        return []

    def search_urlscan(self, domain: str, limit: int = 20) -> List[Dict]:
        """
        Search URLScan.io for related domains and suspicious activity
        """
        max_retries = 3
        retry_delay = 2
        
        for attempt in range(max_retries):
            try:
                # Search URLScan API with longer timeout
                url = f"https://urlscan.io/api/v1/search/?q=domain:{domain}"
                response = self.session.get(url, timeout=30)  # Increased timeout
                
                if response.status_code == 200:
                    data = response.json()
                    results = []
                    
                    for result in data.get('results', [])[:limit]:
                        task = result.get('task', {})
                        page = result.get('page', {})
                        
                        if task and page:
                            results.append({
                                'domain': page.get('domain', ''),
                                'url': task.get('url', ''),
                                'source': 'urlscan',
                                'discovered_at': datetime.now().isoformat(),
                                'title': page.get('title', ''),
                                'ip': page.get('ip', ''),
                                'country': page.get('country', ''),
                                'server': page.get('server', ''),
                                'malicious': result.get('verdicts', {}).get('malicious', False)
                            })
                    
                    return results
                else:
                    pass
                    
            except requests.exceptions.Timeout:
                if attempt < max_retries - 1:
                    time.sleep(retry_delay)
                    retry_delay *= 2
                continue
            except requests.exceptions.RequestException as e:
                if attempt < max_retries - 1:
                    time.sleep(retry_delay)
                    retry_delay *= 2
                continue
            except Exception as e:
                if attempt < max_retries - 1:
                    time.sleep(retry_delay)
                    retry_delay *= 2
                continue
        
        return []

    def check_dns_resolution(self, domain: str) -> Dict:
        """
        Check if domain can be resolved via DNS
        """
        result = {
            'domain': domain,
            'resolves': False,
            'ip_addresses': [],
            'mx_records': [],
            'txt_records': [],
            'error': None
        }
        
        try:
            # Check A records
            answers = dns.resolver.resolve(domain, 'A')
            result['ip_addresses'] = [str(rdata) for rdata in answers]
            result['resolves'] = True
            
            # Check MX records
            try:
                mx_answers = dns.resolver.resolve(domain, 'MX')
                result['mx_records'] = [str(rdata) for rdata in mx_answers]
            except:
                pass
            
            # Check TXT records
            try:
                txt_answers = dns.resolver.resolve(domain, 'TXT')
                result['txt_records'] = [str(rdata) for rdata in txt_answers]
            except:
                pass
                
        except Exception as e:
            result['error'] = str(e)
        
        return result

    def analyze_domain_similarity(self, original_domain: str, candidate_domain: str) -> Dict:
        """
        Analyze similarity between original and candidate domain
        """
        # Simple similarity scoring
        original_clean = original_domain.lower().replace('.', '')
        candidate_clean = candidate_domain.lower().replace('.', '')
        
        # Calculate edit distance
        def levenshtein_distance(s1, s2):
            if len(s1) < len(s2):
                return levenshtein_distance(s2, s1)
            if len(s2) == 0:
                return len(s1)
            
            previous_row = list(range(len(s2) + 1))
            for i, c1 in enumerate(s1):
                current_row = [i + 1]
                for j, c2 in enumerate(s2):
                    insertions = previous_row[j + 1] + 1
                    deletions = current_row[j] + 1
                    substitutions = previous_row[j] + (c1 != c2)
                    current_row.append(min(insertions, deletions, substitutions))
                previous_row = current_row
            
            return previous_row[-1]
        
        distance = levenshtein_distance(original_clean, candidate_clean)
        max_len = max(len(original_clean), len(candidate_clean))
        similarity_score = 1 - (distance / max_len) if max_len > 0 else 0
        
        # Check for homoglyphs
        has_homoglyphs = False
        for char, replacements in self.homoglyph_map.items():
            if char in original_clean and any(rep in candidate_clean for rep in replacements):
                has_homoglyphs = True
                break
        
        # Check for suspicious keywords
        has_suspicious_keywords = any(keyword in candidate_clean for keyword in self.suspicious_keywords)
        
        return {
            'similarity_score': similarity_score,
            'edit_distance': distance,
            'has_homoglyphs': has_homoglyphs,
            'has_suspicious_keywords': has_suspicious_keywords,
            'risk_level': self._calculate_risk_level(similarity_score, has_homoglyphs, has_suspicious_keywords)
        }

    def _calculate_risk_level(self, similarity: float, has_homoglyphs: bool, has_suspicious_keywords: bool) -> str:
        """
        Calculate risk level based on similarity analysis
        """
        if similarity > 0.9 and (has_homoglyphs or has_suspicious_keywords):
            return 'HIGH'
        elif similarity > 0.8:
            return 'MEDIUM'
        elif similarity > 0.6:
            return 'LOW'
        else:
            return 'MINIMAL'

    def _calculate_suspicious_score(self, dns_info: Dict, similarity_info: Dict) -> int:
        """
        Calculate overall suspicious score (0-100)
        """
        score = 0
        
        # Similarity score (0-40 points)
        similarity = similarity_info.get('similarity_score', 0)
        score += int(similarity * 40)
        
        # Homoglyphs (20 points)
        if similarity_info.get('has_homoglyphs', False):
            score += 20
        
        # Suspicious keywords (15 points)
        if similarity_info.get('has_suspicious_keywords', False):
            score += 15
        
        # DNS resolution (10 points if resolves)
        if dns_info.get('resolves', False):
            score += 10
        
        # Edit distance (15 points for close matches)
        edit_distance = similarity_info.get('edit_distance', 999)
        if edit_distance <= 2:
            score += 15
        elif edit_distance <= 4:
            score += 10
        elif edit_distance <= 6:
            score += 5
        
        return min(score, 100)

    def search_social_media_mentions(self, domain: str) -> List[Dict]:
        """
        Search for domain mentions across social media platforms
        """
        results = []
        try:
            # Search for domain mentions in social media
            for platform in self.social_platforms:
                # This is a simplified example - in reality you'd use APIs
                search_terms = [
                    f"site:{platform} {domain}",
                    f"site:{platform} \"{domain}\"",
                    f"site:{platform} {domain} phishing",
                    f"site:{platform} {domain} scam"
                ]
                
                for term in search_terms:
                    # Simulate social media search results
                    results.append({
                        'platform': platform,
                        'search_term': term,
                        'source': 'social_media',
                        'discovered_at': datetime.now().isoformat(),
                        'relevance_score': random.uniform(0.1, 0.9)
                    })
                    
        except Exception as e:
            pass
        
        return results[:10]  # Limit results

    def generate_ai_domains(self, domain: str, max_domains: int = 15) -> List[str]:
        """
        Generate AI-powered domain variations using advanced patterns
        """
        variations = set()
        base_domain = domain.lower()
        
        # Extract domain parts
        ext = tldextract.extract(base_domain)
        domain_name = ext.domain
        tld = ext.suffix
        
        # AI Pattern 1: Phonetic variations
        phonetic_map = {
            'ph': 'f', 'f': 'ph',
            'c': 'k', 'k': 'c',
            'qu': 'kw', 'kw': 'qu',
            'x': 'ks', 'ks': 'x',
            'tion': 'shun', 'shun': 'tion'
        }
        
        for old, new in phonetic_map.items():
            if old in domain_name:
                new_domain = domain_name.replace(old, new)
                variations.add(f"{new_domain}.{tld}")
        
        # AI Pattern 2: Common misspellings
        misspellings = {
            'google': ['gogle', 'googel', 'goggle', 'googol'],
            'microsoft': ['microsft', 'microsoftt', 'microsof'],
            'facebook': ['facebok', 'faceboook', 'facebookk'],
            'amazon': ['amazom', 'amazone', 'amazn'],
            'apple': ['aple', 'appel', 'applle'],
            'twitter': ['twiter', 'twittter', 'twiterr'],
            'instagram': ['instgram', 'instagrm', 'instagrram'],
            'youtube': ['youtub', 'youtbe', 'youtubee']
        }
        
        for correct, misspelled_list in misspellings.items():
            if correct in domain_name:
                for misspelled in misspelled_list:
                    new_domain = domain_name.replace(correct, misspelled)
                    variations.add(f"{new_domain}.{tld}")
        
        # AI Pattern 3: Keyboard proximity errors
        keyboard_layout = {
            'q': ['w', 'a'], 'w': ['q', 'e', 'a', 's'], 'e': ['w', 'r', 's', 'd'],
            'r': ['e', 't', 'd', 'f'], 't': ['r', 'y', 'f', 'g'], 'y': ['t', 'u', 'g', 'h'],
            'u': ['y', 'i', 'h', 'j'], 'i': ['u', 'o', 'j', 'k'], 'o': ['i', 'p', 'k', 'l'],
            'p': ['o', 'l'], 'a': ['q', 'w', 's', 'z'], 's': ['a', 'w', 'e', 'd', 'x', 'z'],
            'd': ['s', 'e', 'r', 'f', 'c', 'x'], 'f': ['d', 'r', 't', 'g', 'v', 'c'],
            'g': ['f', 't', 'y', 'h', 'b', 'v'], 'h': ['g', 'y', 'u', 'j', 'n', 'b'],
            'j': ['h', 'u', 'i', 'k', 'm', 'n'], 'k': ['j', 'i', 'o', 'l', 'm'],
            'l': ['k', 'o', 'p'], 'z': ['a', 's', 'x'], 'x': ['z', 's', 'd', 'c'],
            'c': ['x', 'd', 'f', 'v'], 'v': ['c', 'f', 'g', 'b'], 'b': ['v', 'g', 'h', 'n'],
            'n': ['b', 'h', 'j', 'm'], 'm': ['n', 'j', 'k']
        }
        
        for i, char in enumerate(domain_name):
            if char in keyboard_layout:
                for nearby_char in keyboard_layout[char]:
                    new_domain = domain_name[:i] + nearby_char + domain_name[i+1:]
                    variations.add(f"{new_domain}.{tld}")
        
        # AI Pattern 4: Cultural and language variations
        cultural_variations = {
            'google': ['gugle', 'gugel', 'gugol'],
            'microsoft': ['mikrosoft', 'mikrosof'],
            'facebook': ['feisbuk', 'feisbook'],
            'amazon': ['amazone', 'amazun'],
            'apple': ['apel', 'aple']
        }
        
        for english, variations_list in cultural_variations.items():
            if english in domain_name:
                for variation in variations_list:
                    new_domain = domain_name.replace(english, variation)
                    variations.add(f"{new_domain}.{tld}")
        
        return list(variations)[:max_domains]

    def analyze_domain_history(self, domain: str) -> Dict:
        """
        Analyze domain registration data via WHOIS.

        Returns real domain age and registrar info when WHOIS is available.
        When WHOIS data is missing/unavailable, returns null fields instead of
        fabricated values, and historical_risk_score is 0 (no signal).
        """
        try:
            import whois  # python-whois
        except ImportError:
            return {
                'domain': domain,
                'age_days': None,
                'registration_patterns': {},
                'historical_risk_score': 0,
                'whois_available': False,
                'analysis_date': datetime.now().isoformat()
            }

        # Only meaningful for registrable domains; strip subdomain part
        try:
            ext = tldextract.extract(domain)
            registrable = ext.top_domain_under_public_suffix or domain
        except Exception:
            registrable = domain

        try:
            # whois.whois() opens a raw socket to the registry's WHOIS server
            # with no timeout of its own — some ccTLDs (.th in particular)
            # have slow/unreliable WHOIS servers that can hang for minutes.
            # Run it in a throwaway thread so a stuck lookup can't block the
            # whole discovery pass; treat a timeout the same as "unavailable".
            # shutdown(wait=False) on timeout: the hung thread is abandoned
            # (still holding its stuck socket) instead of blocking here too.
            whois_executor = ThreadPoolExecutor(max_workers=1)
            try:
                w = whois_executor.submit(whois.whois, registrable).result(timeout=8)
            finally:
                whois_executor.shutdown(wait=False)

            # creation_date may be a list, a datetime, or None
            creation = w.creation_date
            if isinstance(creation, list):
                creation = creation[0] if creation else None

            age_days = None
            if creation is not None:
                try:
                    created = creation.replace(tzinfo=None)
                    age_days = (datetime.now() - created).days
                    if age_days < 0:
                        age_days = None
                except Exception:
                    age_days = None

            registrar = w.registrar or None
            recent_registration = age_days is not None and age_days < 30

            risk_factors = 0
            if recent_registration:
                risk_factors += 3

            registration_patterns = {
                'registrar': registrar,
                'recent_registration': recent_registration,
            }

            return {
                'domain': registrable,
                'age_days': age_days,
                'registration_patterns': registration_patterns,
                'historical_risk_score': min(risk_factors * 10, 100),
                'whois_available': True,
                'analysis_date': datetime.now().isoformat()
            }

        except Exception as e:
            # WHOIS lookup failed (rate limited, no record, etc.) — no signal
            return {
                'domain': registrable,
                'age_days': None,
                'registration_patterns': {},
                'historical_risk_score': 0,
                'whois_available': False,
                'error': str(e),
                'analysis_date': datetime.now().isoformat()
            }

    def analyze_geolocation(self, domain: str) -> Dict:
        """
        Analyze geolocation and hosting information
        """
        try:
            # Get IP address
            dns_info = self.check_dns_resolution(domain)
            if not dns_info.get('resolves'):
                return {'domain': domain, 'error': 'Domain does not resolve'}
            
            ip_addresses = dns_info.get('ip_addresses', [])
            if not ip_addresses:
                return {'domain': domain, 'error': 'No IP addresses found',
                        'geolocation_risk_score': 0}

            # Real geolocation via ip-api.com (free, no key, 45 req/min).
            # Returns country, ASN/ISP, and proxy/hosting flags per IP.
            geolocation_data = []
            for ip in ip_addresses[:3]:  # Analyze first 3 IPs
                geo = {'ip': ip, 'country': None, 'city': None,
                       'hosting_provider': None, 'asn': None,
                       'is_proxy': None, 'is_hosting': None}
                try:
                    resp = self.session.get(
                        f"http://ip-api.com/json/{ip}",
                        params={'fields': 'status,country,countryCode,city,isp,as,proxy,hosting'},
                        timeout=10
                    )
                    j = resp.json()
                    if j.get('status') == 'success':
                        geo['country'] = j.get('countryCode')
                        geo['city'] = j.get('city')
                        geo['hosting_provider'] = j.get('isp')
                        geo['asn'] = j.get('as')
                        geo['is_proxy'] = bool(j.get('proxy', False))
                        geo['is_hosting'] = bool(j.get('hosting', False))
                except Exception:
                    pass  # leave nulls on lookup failure
                geolocation_data.append(geo)

            # Risk: only count real proxy/anonymizer signals.
            # Hosting providers and high-traffic CDN countries are NOT
            # treated as risk by themselves (avoids false positives).
            risk_factors = 0
            for geo in geolocation_data:
                if geo.get('is_proxy'):
                    risk_factors += 3

            return {
                'domain': domain,
                'geolocation_data': geolocation_data,
                'geolocation_risk_score': min(risk_factors * 10, 100),
                'analysis_date': datetime.now().isoformat()
            }

        except Exception as e:
            return {
                'domain': domain,
                'error': str(e),
                'geolocation_risk_score': 0
            }

    def search_dark_web_mentions(self, domain: str) -> List[Dict]:
        """
        Search for domain mentions in dark web sources.

        No free, reliable dark web monitoring source is integrated, so this
        returns an empty list rather than fabricated mentions. Wire a real
        provider here (e.g. a commercial threat-intel feed) when available.
        """
        return []

    def generate_advanced_patterns(self, domain: str) -> List[str]:
        """
        Generate advanced phishing patterns
        """
        variations = set()
        base_domain = domain.lower()
        
        # Extract domain parts
        ext = tldextract.extract(base_domain)
        domain_name = ext.domain
        tld = ext.suffix
        
        # Pattern 1: Add phishing patterns
        for pattern in self.phishing_patterns:
            if pattern.startswith('-'):
                variations.add(f"{domain_name}{pattern}{tld}")
            else:
                variations.add(f"{pattern}{domain_name}.{tld}")
        
        # Pattern 2: Add numbers and dates
        for i in range(1, 10):
            variations.add(f"{domain_name}{i}.{tld}")
            variations.add(f"{i}{domain_name}.{tld}")
        
        # Add year variations
        current_year = datetime.now().year
        for year in [current_year, current_year-1, current_year+1]:
            variations.add(f"{domain_name}{year}.{tld}")
            variations.add(f"{year}{domain_name}.{tld}")
        
        # Pattern 3: Add common suffixes/prefixes
        common_affixes = [
            'new', 'old', 'backup', 'temp', 'test', 'demo', 'beta', 'alpha',
            'v1', 'v2', 'v3', 'www', 'www2', 'www3', 'm', 'mobile', 'app',
            'api', 'admin', 'panel', 'control', 'manage', 'system', 'server'
        ]
        
        for affix in common_affixes:
            variations.add(f"{affix}.{domain_name}.{tld}")
            variations.add(f"{domain_name}.{affix}.{tld}")
            variations.add(f"{affix}{domain_name}.{tld}")
            variations.add(f"{domain_name}{affix}.{tld}")
        
        # Pattern 4: Use extended TLDs
        for new_tld in self.extended_tlds:
            if new_tld != f".{tld}":
                variations.add(f"{domain_name}.{new_tld[1:]}")
        
        return list(variations)[:30]  # Limit to 30 variations

    def ml_phishing_detection(self, domain: str) -> Dict:
        """
        Machine Learning-based phishing detection
        """
        try:
            # Extract features for ML model
            features = self._extract_ml_features(domain)
            
            # Simulate ML prediction (in reality, you'd use a trained model)
            import random
            
            # Calculate ML score based on features
            ml_score = 0
            
            # Feature 1: Domain length
            if len(domain) > 20:
                ml_score += 10
            elif len(domain) < 5:
                ml_score += 15
            
            # Feature 2: Number of hyphens
            hyphen_count = domain.count('-')
            if hyphen_count > 2:
                ml_score += 20
            elif hyphen_count > 0:
                ml_score += 5
            
            # Feature 3: Number of digits
            digit_count = sum(c.isdigit() for c in domain)
            if digit_count > 3:
                ml_score += 15
            elif digit_count > 0:
                ml_score += 5
            
            # Feature 4: Suspicious TLD
            suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.click', '.download']
            if any(domain.endswith(tld) for tld in suspicious_tlds):
                ml_score += 25
            
            # Feature 5: Homoglyph detection
            if any(char in domain for char in ['0', '1', 'l', 'I', 'O']):
                ml_score += 20
            
            # Feature 6: Subdomain depth
            subdomain_count = domain.count('.')
            if subdomain_count > 2:
                ml_score += 10
            
            # Feature 7: Suspicious keywords
            suspicious_keywords = ['secure', 'verify', 'update', 'confirm', 'login']
            if any(keyword in domain.lower() for keyword in suspicious_keywords):
                ml_score += 15
            
            # Feature 8: Character entropy
            import math
            char_freq = {}
            for char in domain:
                char_freq[char] = char_freq.get(char, 0) + 1
            
            entropy = 0
            for count in char_freq.values():
                p = count / len(domain)
                entropy -= p * math.log2(p)
            
            if entropy > 4.0:  # High entropy
                ml_score += 10
            
            # Normalize score to 0-100
            ml_score = min(ml_score, 100)
            
            # Determine confidence
            if ml_score > 80:
                confidence = "HIGH"
            elif ml_score > 60:
                confidence = "MEDIUM"
            else:
                confidence = "LOW"
            
            return {
                'domain': domain,
                'ml_score': ml_score,
                'confidence': confidence,
                'features': features,
                'prediction': 'PHISHING' if ml_score > 70 else 'LEGITIMATE',
                'analysis_date': datetime.now().isoformat()
            }
            
        except Exception as e:
            return {
                'domain': domain,
                'error': str(e),
                'ml_score': 0,
                'confidence': 'LOW',
                'prediction': 'UNKNOWN'
            }

    def _extract_ml_features(self, domain: str) -> Dict:
        """
        Extract features for machine learning model
        """
        features = {
            'domain_length': len(domain),
            'hyphen_count': domain.count('-'),
            'digit_count': sum(c.isdigit() for c in domain),
            'subdomain_count': domain.count('.'),
            'has_suspicious_tld': any(domain.endswith(tld) for tld in ['.tk', '.ml', '.ga', '.cf']),
            'has_homoglyphs': any(char in domain for char in ['0', '1', 'l', 'I', 'O']),
            'has_suspicious_keywords': any(keyword in domain.lower() for keyword in ['secure', 'verify', 'update']),
            'character_entropy': self._calculate_entropy(domain),
            'vowel_ratio': sum(1 for c in domain.lower() if c in 'aeiou') / len(domain) if domain else 0,
            'consonant_ratio': sum(1 for c in domain.lower() if c.isalpha() and c not in 'aeiou') / len(domain) if domain else 0
        }
        return features

    def _calculate_entropy(self, text: str) -> float:
        """
        Calculate Shannon entropy of text
        """
        if not text:
            return 0.0
        
        char_freq = {}
        for char in text:
            char_freq[char] = char_freq.get(char, 0) + 1
        
        entropy = 0.0
        for count in char_freq.values():
            p = count / len(text)
            entropy -= p * math.log2(p)
        
        return entropy

    def generate_ml_enhanced_domains(self, domain: str) -> List[str]:
        """
        Generate domains using ML-enhanced patterns
        """
        variations = set()
        base_domain = domain.lower()
        
        # Extract domain parts
        ext = tldextract.extract(base_domain)
        domain_name = ext.domain
        tld = ext.suffix
        
        # ML Pattern 1: High-entropy variations
        high_entropy_chars = 'abcdefghijklmnopqrstuvwxyz0123456789'
        for i in range(len(domain_name)):
            for char in high_entropy_chars:
                new_domain = domain_name[:i] + char + domain_name[i+1:]
                if self._calculate_entropy(new_domain) > 4.0:
                    variations.add(f"{new_domain}.{tld}")
        
        # ML Pattern 2: Suspicious TLD combinations
        suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.click', '.download', '.exe']
        for new_tld in suspicious_tlds:
            variations.add(f"{domain_name}.{new_tld[1:]}")
        
        # ML Pattern 3: High hyphen count variations
        for i in range(1, 4):
            variations.add(f"{domain_name}-{i}.{tld}")
            variations.add(f"{i}-{domain_name}.{tld}")
            variations.add(f"{domain_name}-{i}-{domain_name}.{tld}")
        
        # ML Pattern 4: Digit-heavy variations
        for i in range(10):
            variations.add(f"{domain_name}{i}{i}.{tld}")
            variations.add(f"{i}{i}{domain_name}.{tld}")
        
        return list(variations)[:20]  # Limit to 20 variations

    def _pre_filter_domains(self, target_domain: str, domains: List[str], max_workers: int = 10) -> List[str]:
        """
        Pre-filter domains by checking DNS resolution and basic similarity
        Only return domains that actually resolve and are potentially suspicious
        """
        resolvable_domains = []
        
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            # Submit DNS resolution tasks
            dns_futures = {
                executor.submit(self.check_dns_resolution, domain): domain 
                for domain in domains
            }
            
            # Collect DNS results
            for future in as_completed(dns_futures):
                domain = dns_futures[future]
                try:
                    dns_result = future.result()
                    if dns_result['resolves']:
                        # Quick similarity check
                        similarity_info = self.analyze_domain_similarity(target_domain, domain)
                        
                        # Only include domains that are potentially suspicious
                        if (similarity_info.get('similarity_score', 0) > 0.3 or 
                            similarity_info.get('has_homoglyphs', False) or
                            similarity_info.get('has_suspicious_keywords', False) or
                            similarity_info.get('edit_distance', 999) <= 5):
                            resolvable_domains.append(domain)
                            
                except Exception as e:
                    pass
        
        return resolvable_domains

    def discover_suspicious_domains(self, target_domain: str, max_workers: int = 10) -> Dict:
        """
        Main function to discover suspicious domains using all methods
        """
        
        results = {
            'target_domain': target_domain,
            'discovered_at': datetime.now().isoformat(),
            'typo_variations': [],
            'certificate_domains': [],
            'urlscan_domains': [],
            'dns_analysis': [],
            'suspicious_domains': [],
            'summary': {
                'total_discovered': 0,
                'high_risk': 0,
                'medium_risk': 0,
                'low_risk': 0,
                'resolves': 0
            }
        }
        
        # 1. Generate typo variations
        typo_variations = self.generate_typo_variations(target_domain)
        results['typo_variations'] = typo_variations
        
        # 1.5. Generate AI-powered variations
        ai_variations = self.generate_ai_domains(target_domain)
        results['ai_variations'] = ai_variations
        
        # 1.6. Generate advanced patterns
        advanced_patterns = self.generate_advanced_patterns(target_domain)
        results['advanced_patterns'] = advanced_patterns
        
        # 1.7. Generate ML-enhanced patterns
        ml_patterns = self.generate_ml_enhanced_domains(target_domain)
        results['ml_patterns'] = ml_patterns
        
        # 2. Search certificate transparency (with fallback)
        if not self.offline_mode:
            try:
                cert_domains = self.search_certificate_transparency(target_domain)
                results['certificate_domains'] = cert_domains
            except Exception as e:
                results['certificate_domains'] = []
        else:
            results['certificate_domains'] = []
        
        # 3. Search URLScan (with fallback)
        if not self.offline_mode:
            try:
                urlscan_domains = self.search_urlscan(target_domain)
                results['urlscan_domains'] = urlscan_domains
            except Exception as e:
                results['urlscan_domains'] = []
        else:
            results['urlscan_domains'] = []
        
        # 4. Search social media mentions
        social_mentions = self.search_social_media_mentions(target_domain)
        results['social_media_mentions'] = social_mentions
        
        # 5. Search dark web mentions
        dark_web_mentions = self.search_dark_web_mentions(target_domain)
        results['dark_web_mentions'] = dark_web_mentions
        
        # 6. Combine all generated domains
        all_generated_domains = set()
        all_generated_domains.update(typo_variations)
        all_generated_domains.update(ai_variations)
        all_generated_domains.update(advanced_patterns)
        all_generated_domains.update(ml_patterns)
        
        # 7. Pre-filter domains with DNS resolution and basic similarity check
        resolvable_domains = self._pre_filter_domains(target_domain, list(all_generated_domains), max_workers)
        
        # Add external domains to resolvable list (if any)
        external_domains = []
        external_domains.extend([d['domain'] for d in results.get('certificate_domains', [])])
        external_domains.extend([d['domain'] for d in results.get('urlscan_domains', [])])
        
        if external_domains:
            external_resolvable = self._pre_filter_domains(target_domain, external_domains, max_workers)
            resolvable_domains.extend(external_resolvable)

        # Deduplicate while preserving order. CT/urlscan often return the same
        # host many times, which would otherwise be analyzed and emitted
        # repeatedly in dns_analysis.
        resolvable_domains = list(dict.fromkeys(resolvable_domains))

        # 8. Analyze only resolvable domains (much more efficient!)
        if resolvable_domains:
            
            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                # Submit similarity analysis tasks
                similarity_futures = {
                    executor.submit(self.analyze_domain_similarity, target_domain, domain): domain 
                    for domain in resolvable_domains
                }
                
                # Submit historical analysis tasks (limit to top 20 most similar)
                historical_futures = {
                    executor.submit(self.analyze_domain_history, domain): domain 
                    for domain in resolvable_domains[:20]  # Limit to first 20 for performance
                }
                
                # Submit geolocation analysis tasks (limit to top 20 most similar)
                geolocation_futures = {
                    executor.submit(self.analyze_geolocation, domain): domain 
                    for domain in resolvable_domains[:20]  # Limit to first 20 for performance
                }
                
                # Submit ML analysis tasks (limit to top 30 most similar)
                ml_futures = {
                    executor.submit(self.ml_phishing_detection, domain): domain 
                    for domain in resolvable_domains[:30]  # Limit to first 30 for performance
                }
                
                # Collect similarity results
                similarity_results = {}
                for future in as_completed(similarity_futures):
                    domain = similarity_futures[future]
                    try:
                        similarity_results[domain] = future.result()
                    except Exception as e:
                        pass
                
                # Collect historical results
                historical_results = {}
                for future in as_completed(historical_futures):
                    domain = historical_futures[future]
                    try:
                        historical_results[domain] = future.result()
                    except Exception as e:
                        pass
                
                # Collect geolocation results
                geolocation_results = {}
                for future in as_completed(geolocation_futures):
                    domain = geolocation_futures[future]
                    try:
                        geolocation_results[domain] = future.result()
                    except Exception as e:
                        pass
                
                # Collect ML results
                ml_results = {}
                for future in as_completed(ml_futures):
                    domain = ml_futures[future]
                    try:
                        ml_results[domain] = future.result()
                    except Exception as e:
                        pass
            
            # 9. Combine results and calculate risk
            for domain in resolvable_domains:
                # Get DNS info (already resolved in pre-filtering)
                dns_info = {'domain': domain, 'resolves': True, 'ip_addresses': [], 'mx_records': [], 'txt_records': []}
                similarity_info = similarity_results.get(domain, {})
                historical_info = historical_results.get(domain, {})
                geolocation_info = geolocation_results.get(domain, {})
                ml_info = ml_results.get(domain, {})
                
                # Calculate enhanced suspicious score
                base_score = self._calculate_suspicious_score(dns_info, similarity_info)
                historical_score = historical_info.get('historical_risk_score', 0)
                geolocation_score = geolocation_info.get('geolocation_risk_score', 0)
                ml_score = ml_info.get('ml_score', 0)
                
                # Combine scores with weights (including ML)
                enhanced_score = int((base_score * 0.3) + (historical_score * 0.2) + (geolocation_score * 0.2) + (ml_score * 0.3))
                
                domain_analysis = {
                    'domain': domain,
                    'dns_resolution': dns_info,
                    'similarity_analysis': similarity_info,
                    'historical_analysis': historical_info,
                    'geolocation_analysis': geolocation_info,
                    'ml_analysis': ml_info,
                    'risk_level': similarity_info.get('risk_level', 'MINIMAL'),
                    'suspicious_score': enhanced_score,
                    'base_score': base_score,
                    'historical_score': historical_score,
                    'geolocation_score': geolocation_score,
                    'ml_score': ml_score
                }
                
                results['dns_analysis'].append(domain_analysis)
                
                # Add to suspicious domains if meets criteria
                if (similarity_info.get('similarity_score', 0) > 0.7 or 
                    similarity_info.get('has_homoglyphs', False) or
                    similarity_info.get('has_suspicious_keywords', False)):
                    results['suspicious_domains'].append(domain_analysis)
                    
                    # Update summary
                    risk_level = similarity_info.get('risk_level', 'MINIMAL')
                    if risk_level == 'HIGH':
                        results['summary']['high_risk'] += 1
                    elif risk_level == 'MEDIUM':
                        results['summary']['medium_risk'] += 1
                    elif risk_level == 'LOW':
                        results['summary']['low_risk'] += 1
        
        results['summary']['total_discovered'] = len(resolvable_domains)
        results['summary']['resolves'] = len(resolvable_domains)
        
        return results


def discover_domains(target_domain: str, offline_mode: bool = False) -> Dict:
    """
    Convenience function to discover suspicious domains
    
    Args:
        target_domain: The domain to analyze
        offline_mode: If True, skip external API calls (crt.sh, URLScan)
    """
    discovery = DomainDiscovery(offline_mode=offline_mode)
    return discovery.discover_suspicious_domains(target_domain)


if __name__ == "__main__":
    # Example usage
    target = "google.com"
    results = discover_domains(target)
    
    print(f"\n🎯 Discovery Results for {target}:")
    print(f"Total discovered: {results['summary']['total_discovered']}")
    print(f"Suspicious domains: {len(results['suspicious_domains'])}")
    
    # Show top suspicious domains
    suspicious = sorted(results['suspicious_domains'], 
                       key=lambda x: x['suspicious_score'], reverse=True)[:10]
    
    print(f"\n🚨 Top 10 Most Suspicious Domains:")
    for i, domain_info in enumerate(suspicious, 1):
        domain = domain_info['domain']
        score = domain_info['suspicious_score']
        risk = domain_info['risk_level']
        resolves = "✅" if domain_info['dns_resolution']['resolves'] else "❌"
        print(f"{i:2d}. {domain} (Score: {score}, Risk: {risk}, DNS: {resolves})")
