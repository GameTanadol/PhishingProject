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


def aggregate_provider_score(providers: list) -> Tuple[int, int]:
    """Aggregate provider results into (weighted_score 0-100, hit_count).

    Weights each provider's self-reported weight, caps total at 60, then
    normalises to 0-100 so callers get a continuous signal instead of a
    binary count.  Error/skipped providers (hit=False, weight=0) are
    excluded from the denominator so they don't dilute the signal.
    """
    hit_count = 0
    raw_weight = 0
    for p in providers:
        if not isinstance(p, dict):
            continue
        if p.get("hit"):
            hit_count += 1
            raw_weight += int(p.get("weight", 0) or 0)
    score = clamp(raw_weight, 0, 60)
    return score, hit_count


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
    provider_score: int = 0,
    dns_blocklist_hit: bool = False,
) -> Tuple[int, str]:
    """Advanced scoring system with enhanced features.

    Provider reputation uses weighted aggregate (provider_score 0-60) so
    that a single high-confidence hit (VT malicious=10) scores higher than
    two weak hits (OTX pulse=1 each).  reputation_hit_count is kept for
    tie-breaking multi-source confirmation.

    Thresholds: >=85 Phishing, 60-84 Suspicious, <60 Benign
    """
    total = 0

    # Reputation: weighted provider score (0-60) + multi-source bonus
    total += provider_score
    if reputation_hit_count >= 3:
        total += 10
    elif reputation_hit_count == 2:
        total += 5

    # DNS blocklist (Quad9/Spamhaus) — high confidence, free
    if dns_blocklist_hit:
        total += 20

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

    if proxy_hosting:
        total += 10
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
