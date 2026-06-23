from typing import Tuple, Optional


def clamp(n: int, lo: int = 0, hi: int = 100) -> int:
    return max(lo, min(hi, n))


def compute_score_v2(
    *,
    reputation_hit: bool,
    keyword_indicators: bool,
    domain_age_days: Optional[int],
    free_hosting: bool,
    hotlink_assets: bool,
) -> Tuple[int, str]:
    """Compute score with fixed weights per spec.

    - Reputation hit → +40 (any provider)
    - Keyword phishing indicators → +20
    - Domain age < 90 days → +15
    - Free hosting → +10
    - Hotlink official assets → +10
    Thresholds: ≥80 Phishing, 55–79 Suspicious, <55 Benign
    """
    total = 0
    if reputation_hit:
        total += 40
    if keyword_indicators:
        total += 20
    if domain_age_days is not None and 0 <= domain_age_days < 90:
        total += 15
    if free_hosting:
        total += 10
    if hotlink_assets:
        total += 10
    total = clamp(total, 0, 100)

    if total >= 80:
        label = "Phishing"
    elif total >= 55:
        label = "Suspicious"
    else:
        label = "Benign"
    return total, label


def compute_score_v3(
    *,
    reputation_hit_count: int,
    keyword_indicators: bool,
    domain_age_days: Optional[int],
    free_hosting: bool,
    hotlink_assets: bool,
    login_form_found: bool = False,
    favicon_match: bool = False,
    redirect_off_host: bool = False,
    visual_similarity: Optional[float] = None,
    ssl_issues: bool = False,
    redirect_chain: int = 0,
    javascript_obfuscation: bool = False,
    form_analysis: bool = False,
    url_entropy: Optional[float] = None,
    dns_issues: bool = False,
    proxy_hosting: bool = False,
    geolocation_score: int = 0,
    historical_score: int = 0,
) -> Tuple[int, str]:
    """Advanced scoring system with enhanced features.

    - Reputation hit: 1 source → +15, 2+ sources → +35 (multi-source confirmation reduces false positives)
    - Keyword phishing indicators → +18
    - Domain age < 90 days → +12
    - Free hosting → +8
    - Hotlink official assets → +8
    - Login form found at common paths → +10
    - Favicon byte-identical to official site → +15
    - Redirects off to a different host (link cloaking) → +18
    - Visual similarity > 0.8 → +15
    - SSL issues → +10
    - Multiple redirects (>3) → +8
    - JavaScript obfuscation → +12
    - Suspicious form analysis → +10
    - High URL entropy (>4.5) → +8
    - DNS issues → +6
    - Proxy/anonymizer hosting (real geo data) → +10
    - Geolocation risk score (real, scaled) → up to +8
    - Historical/registration risk (real WHOIS) → up to +6
    Thresholds: ≥85 Phishing, 60–84 Suspicious, <60 Benign
    """
    total = 0

    # Core reputation and content analysis
    if reputation_hit_count >= 2:
        total += 35
    elif reputation_hit_count == 1:
        total += 15
    if keyword_indicators:
        total += 18
    if domain_age_days is not None and 0 <= domain_age_days < 90:
        total += 12
    if free_hosting:
        total += 8
    if hotlink_assets:
        total += 8
    if login_form_found:
        total += 10
    if favicon_match:
        total += 15
    if redirect_off_host:
        total += 18

    # Advanced visual and technical analysis
    if visual_similarity is not None and visual_similarity > 0.8:
        total += 15
    if ssl_issues:
        total += 10
    if redirect_chain > 3:
        total += 8
    if javascript_obfuscation:
        total += 12
    if form_analysis:
        total += 10
    if url_entropy is not None and url_entropy > 4.5:
        total += 8
    if dns_issues:
        total += 6

    # Real network/registration reputation (from ip-api.com + WHOIS/RDAP)
    if proxy_hosting:
        total += 10
    # geolocation_score / historical_score are 0–100; scale down and cap
    total += min(int(geolocation_score * 0.08), 8)
    total += min(int(historical_score * 0.06), 6)

    total = clamp(total, 0, 100)

    if total >= 85:
        label = "Phishing"
    elif total >= 60:
        label = "Suspicious"
    else:
        label = "Benign"
    return total, label
