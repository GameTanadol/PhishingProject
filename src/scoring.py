from typing import Dict, Optional, Tuple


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
    """Compute score with fixed weights per legacy spec."""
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
    """Aggregate provider results into (weighted_score 0-60, hit_count).

    Deduplicates by provider name (keeping highest weight) and only counts
    providers with hit=True and positive weight so informational entries
    never inflate multi-source hit counts.
    """
    best_by_name: Dict[str, int] = {}
    unnamed_weights = []

    for p in providers:
        if not isinstance(p, dict):
            continue
        if not p.get("hit"):
            continue
        w = max(0, int(p.get("weight", 0) or 0))
        if w <= 0:
            continue
        name = str(p.get("name") or "").strip().lower()
        if name:
            best_by_name[name] = max(best_by_name.get(name, 0), w)
        else:
            unnamed_weights.append(w)

    all_weights = list(best_by_name.values()) + unnamed_weights
    hit_count = len(all_weights)
    score = clamp(sum(all_weights), 0, 60)
    return score, hit_count


def compute_score_v3_breakdown(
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
    ml_score: Optional[float] = None,
) -> Tuple[int, str, Dict[str, int]]:
    """Compute score, label, and per-signal point breakdown."""
    breakdown: Dict[str, int] = {}

    def _add(key: str, pts: int) -> None:
        if pts > 0:
            breakdown[key] = pts

    # 1. Reputation providers (capped 0-60) + multi-source confirmation bonus
    _add("provider_score", clamp(int(provider_score or 0), 0, 60))
    if reputation_hit_count >= 3:
        _add("multi_source_bonus", 10)
    elif reputation_hit_count == 2:
        _add("multi_source_bonus", 5)

    # 2. DNS blocklist (Quad9 / Spamhaus DBL)
    if dns_blocklist_hit:
        _add("dns_blocklist", 20)

    # 3. Core phishing & Thai-market signals
    if keyword_indicators:
        _add("keyword_indicators", 18)

    if domain_age_days is not None and domain_age_days >= 0:
        if domain_age_days < 30:
            _add("very_young_domain_30d", 15)
        elif domain_age_days < 90:
            _add("young_domain_90d", 10)

    if free_hosting:
        _add("free_hosting", 8)
    if hotlink_assets:
        _add("hotlink_assets", 8)
    if login_form_found:
        _add("login_form", 10)
    if favicon_match:
        _add("favicon_match", 15)
    if redirect_off_host:
        _add("redirect_off_host", 18)

    # 4. Advanced analysis signals
    if visual_similarity is not None:
        if visual_similarity > 0.8:
            _add("visual_similarity_high", 15)
        elif visual_similarity > 0.65:
            _add("visual_similarity_medium", 8)
    if ssl_issues:
        _add("ssl_issues", 10)
    if redirect_chain > 3:
        _add("redirect_chain", 8)
    if javascript_obfuscation:
        _add("javascript_obfuscation", 12)
    if form_analysis:
        _add("suspicious_form", 10)
    if url_entropy is not None and url_entropy > 4.5:
        _add("url_entropy", 8)
    if dns_issues:
        _add("dns_issues", 6)

    # 5. Network / registration risk
    if proxy_hosting:
        _add("proxy_hosting", 10)
    geo_pts = min(int(clamp(int(geolocation_score or 0), 0, 100) * 0.08), 8)
    hist_pts = min(int(clamp(int(historical_score or 0), 0, 100) * 0.06), 6)
    _add("geolocation_risk", geo_pts)
    _add("historical_risk", hist_pts)

    # 6. Optional ML score contribution (when passed by caller)
    if ml_score is not None:
        if ml_score >= 0.7:
            _add("ml_high_risk", 10)
        elif ml_score >= 0.5:
            _add("ml_medium_risk", 5)

    # 7. Zero-day brand-clone synergy bonus:
    # ช่วยจับเว็บปลอมแบรนด์ไทยเปิดใหม่ที่ยังไม่ติด blacklist ของ provider
    has_brand_clone = bool(
        favicon_match
        or hotlink_assets
        or (visual_similarity is not None and visual_similarity > 0.75)
    )
    has_cred_harvest = bool(login_form_found or form_analysis)
    has_phish_context = bool(
        keyword_indicators
        or (domain_age_days is not None and 0 <= domain_age_days < 30)
    )
    if has_brand_clone and has_cred_harvest and has_phish_context:
        _add("zero_day_clone_synergy", 15)

    total = clamp(sum(breakdown.values()), 0, 100)

    if total >= 85:
        label = "Phishing"
    elif total >= 60:
        label = "Suspicious"
    else:
        label = "Benign"
    return total, label, breakdown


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
    ml_score: Optional[float] = None,
) -> Tuple[int, str]:
    """Advanced scoring system with weighted providers and zero-day clone synergy.

    Thresholds: >=85 Phishing, 60-84 Suspicious, <60 Benign
    """
    total, label, _ = compute_score_v3_breakdown(
        reputation_hit_count=reputation_hit_count,
        keyword_indicators=keyword_indicators,
        domain_age_days=domain_age_days,
        free_hosting=free_hosting,
        hotlink_assets=hotlink_assets,
        login_form_found=login_form_found,
        favicon_match=favicon_match,
        redirect_off_host=redirect_off_host,
        visual_similarity=visual_similarity,
        ssl_issues=ssl_issues,
        redirect_chain=redirect_chain,
        javascript_obfuscation=javascript_obfuscation,
        form_analysis=form_analysis,
        url_entropy=url_entropy,
        dns_issues=dns_issues,
        proxy_hosting=proxy_hosting,
        geolocation_score=geolocation_score,
        historical_score=historical_score,
        provider_score=provider_score,
        dns_blocklist_hit=dns_blocklist_hit,
        ml_score=ml_score,
    )
    return total, label