"""
Machine Learning enhancements for phishing detection.
"""
import re
import math
from typing import Dict, Any, List, Tuple
from urllib.parse import urlparse
import hashlib


def extract_advanced_features(url: str, domain: str, html_content: str = None) -> Dict[str, Any]:
    """Extract advanced features for ML-based phishing detection."""
    features = {}
    
    # URL-based features
    features.update(_extract_url_features(url))
    
    # Domain-based features
    features.update(_extract_domain_features(domain))
    
    # HTML-based features
    if html_content:
        features.update(_extract_html_features(html_content))
    
    return features


def _extract_url_features(url: str) -> Dict[str, Any]:
    """Extract URL-based features."""
    features = {}
    
    try:
        parsed = urlparse(url)
        
        # Basic URL features
        features['url_length'] = len(url)
        features['domain_length'] = len(parsed.netloc)
        features['path_length'] = len(parsed.path)
        features['query_length'] = len(parsed.query)
        
        # URL structure features
        features['num_dots'] = url.count('.')
        features['num_hyphens'] = url.count('-')
        features['num_underscores'] = url.count('_')
        features['num_slashes'] = url.count('/')
        features['num_question_marks'] = url.count('?')
        features['num_equals'] = url.count('=')
        features['num_ampersands'] = url.count('&')
        
        # Protocol features
        features['uses_https'] = 1 if parsed.scheme == 'https' else 0
        features['uses_http'] = 1 if parsed.scheme == 'http' else 0
        
        # Port features
        features['has_port'] = 1 if parsed.port else 0
        features['port_number'] = parsed.port or 0
        
        # Path features
        features['has_path'] = 1 if parsed.path else 0
        features['path_depth'] = len([p for p in parsed.path.split('/') if p])
        features['has_query'] = 1 if parsed.query else 0
        features['has_fragment'] = 1 if parsed.fragment else 0
        
        # Suspicious patterns
        features['has_ip'] = 1 if re.match(r'^\d+\.\d+\.\d+\.\d+', parsed.netloc) else 0
        features['has_suspicious_tld'] = 1 if any(tld in parsed.netloc.lower() for tld in ['.tk', '.ml', '.ga', '.cf']) else 0
        
        # Entropy features
        features['url_entropy'] = _calculate_entropy(url)
        features['domain_entropy'] = _calculate_entropy(parsed.netloc)
        features['path_entropy'] = _calculate_entropy(parsed.path)
        
        # Character distribution
        features['digit_ratio'] = sum(c.isdigit() for c in url) / len(url) if url else 0
        features['letter_ratio'] = sum(c.isalpha() for c in url) / len(url) if url else 0
        features['special_char_ratio'] = sum(not c.isalnum() for c in url) / len(url) if url else 0
        
    except Exception:
        # Set default values if parsing fails
        features.update({
            'url_length': 0, 'domain_length': 0, 'path_length': 0, 'query_length': 0,
            'num_dots': 0, 'num_hyphens': 0, 'num_underscores': 0, 'num_slashes': 0,
            'num_question_marks': 0, 'num_equals': 0, 'num_ampersands': 0,
            'uses_https': 0, 'uses_http': 0, 'has_port': 0, 'port_number': 0,
            'has_path': 0, 'path_depth': 0, 'has_query': 0, 'has_fragment': 0,
            'has_ip': 0, 'has_suspicious_tld': 0, 'url_entropy': 0, 'domain_entropy': 0,
            'path_entropy': 0, 'digit_ratio': 0, 'letter_ratio': 0, 'special_char_ratio': 0
        })
    
    return features


def _extract_domain_features(domain: str) -> Dict[str, Any]:
    """Extract domain-based features."""
    features = {}
    
    try:
        # Basic domain features
        features['domain_length'] = len(domain)
        features['subdomain_count'] = len(domain.split('.')) - 2  # Subtract TLD and domain
        features['has_subdomain'] = 1 if '.' in domain and len(domain.split('.')) > 2 else 0
        
        # TLD features
        tld = domain.split('.')[-1] if '.' in domain else ''
        features['tld_length'] = len(tld)
        features['is_common_tld'] = 1 if tld in ['com', 'org', 'net', 'edu', 'gov'] else 0
        
        # Domain name features
        domain_name = domain.split('.')[0] if '.' in domain else domain
        features['domain_name_length'] = len(domain_name)
        features['domain_name_entropy'] = _calculate_entropy(domain_name)
        
        # Suspicious patterns
        features['has_numbers'] = 1 if any(c.isdigit() for c in domain_name) else 0
        features['has_hyphens'] = 1 if '-' in domain_name else 0
        features['has_underscores'] = 1 if '_' in domain_name else 0
        
        # Brand similarity (simplified)
        features['suspicious_keywords'] = _count_suspicious_keywords(domain_name)
        
    except Exception:
        features.update({
            'domain_length': 0, 'subdomain_count': 0, 'has_subdomain': 0,
            'tld_length': 0, 'is_common_tld': 0, 'domain_name_length': 0,
            'domain_name_entropy': 0, 'has_numbers': 0, 'has_hyphens': 0,
            'has_underscores': 0, 'suspicious_keywords': 0
        })
    
    return features


def _extract_html_features(html_content: str) -> Dict[str, Any]:
    """Extract HTML-based features."""
    features = {}
    
    try:
        html_lower = html_content.lower()
        
        # Basic HTML features
        features['html_length'] = len(html_content)
        features['title_length'] = len(re.findall(r'<title[^>]*>(.*?)</title>', html_lower, re.DOTALL))
        
        # Form features
        features['form_count'] = html_lower.count('<form')
        features['input_count'] = html_lower.count('<input')
        features['password_inputs'] = html_lower.count('type="password"')
        features['hidden_inputs'] = html_lower.count('type="hidden"')
        
        # Script features
        features['script_count'] = html_lower.count('<script')
        features['external_scripts'] = html_lower.count('src=')
        features['inline_scripts'] = html_lower.count('<script>') - html_lower.count('src=')
        
        # Link features
        features['link_count'] = html_lower.count('<a ')
        features['external_links'] = html_lower.count('href="http')
        features['internal_links'] = html_lower.count('href="/') + html_lower.count('href="#')
        
        # Image features
        features['image_count'] = html_lower.count('<img')
        features['external_images'] = html_lower.count('src="http')
        
        # Meta features
        features['meta_count'] = html_lower.count('<meta')
        features['has_description'] = 1 if 'name="description"' in html_lower else 0
        features['has_keywords'] = 1 if 'name="keywords"' in html_lower else 0
        
        # Suspicious patterns
        features['suspicious_js_functions'] = _count_suspicious_js_functions(html_content)
        features['suspicious_attributes'] = _count_suspicious_attributes(html_content)
        
        # Content analysis
        features['text_to_html_ratio'] = len(re.sub(r'<[^>]+>', '', html_content)) / len(html_content) if html_content else 0
        
    except Exception:
        features.update({
            'html_length': 0, 'title_length': 0, 'form_count': 0, 'input_count': 0,
            'password_inputs': 0, 'hidden_inputs': 0, 'script_count': 0,
            'external_scripts': 0, 'inline_scripts': 0, 'link_count': 0,
            'external_links': 0, 'internal_links': 0, 'image_count': 0,
            'external_images': 0, 'meta_count': 0, 'has_description': 0,
            'has_keywords': 0, 'suspicious_js_functions': 0, 'suspicious_attributes': 0,
            'text_to_html_ratio': 0
        })
    
    return features


def _calculate_entropy(text: str) -> float:
    """Calculate Shannon entropy of text."""
    if not text:
        return 0.0
    
    char_counts = {}
    for char in text:
        char_counts[char] = char_counts.get(char, 0) + 1
    
    entropy = 0.0
    text_len = len(text)
    for count in char_counts.values():
        probability = count / text_len
        if probability > 0:
            entropy -= probability * math.log2(probability)
    
    return entropy


def _count_suspicious_keywords(text: str) -> int:
    """Count suspicious keywords in text."""
    suspicious_keywords = [
        'login', 'signin', 'sign-in', 'log-in', 'secure', 'verify', 'verification',
        'account', 'profile', 'dashboard', 'portal', 'support', 'help', 'assistance',
        'update', 'upgrade', 'renew', 'expire', 'expired', 'reset', 'password',
        'change', 'modify', 'wallet', 'payment', 'pay', 'billing', 'invoice',
        'auth', 'authentication', 'authorize', 'access', 'confirm', 'confirmation',
        'validate', 'validation', 'suspended', 'blocked', 'locked', 'restricted',
        'urgent', 'immediate', 'action required', 'verify now'
    ]
    
    text_lower = text.lower()
    count = 0
    for keyword in suspicious_keywords:
        if keyword in text_lower:
            count += 1
    
    return count


def _count_suspicious_js_functions(html_content: str) -> int:
    """Count suspicious JavaScript functions."""
    suspicious_functions = [
        'eval(', 'unescape(', 'String.fromCharCode', 'atob(', 'btoa(',
        'document.write', 'innerHTML', 'outerHTML', 'setTimeout', 'setInterval'
    ]
    
    count = 0
    for func in suspicious_functions:
        count += html_content.count(func)
    
    return count


def _count_suspicious_attributes(html_content: str) -> int:
    """Count suspicious HTML attributes."""
    suspicious_attributes = [
        'onclick', 'onload', 'onerror', 'onmouseover', 'onmouseout',
        'onfocus', 'onblur', 'onchange', 'onsubmit', 'onreset'
    ]
    
    count = 0
    for attr in suspicious_attributes:
        count += html_content.lower().count(attr)
    
    return count


def calculate_ml_score(features: Dict[str, Any]) -> Tuple[float, str]:
    """Calculate ML-based phishing score using rule-based approach."""
    score = 0.0
    
    # URL-based scoring
    if features.get('url_length', 0) > 100:
        score += 0.1
    if features.get('url_entropy', 0) > 4.0:
        score += 0.15
    if features.get('has_ip', 0):
        score += 0.2
    if features.get('has_suspicious_tld', 0):
        score += 0.15
    if features.get('special_char_ratio', 0) > 0.3:
        score += 0.1
    
    # Domain-based scoring
    if features.get('subdomain_count', 0) > 3:
        score += 0.1
    if features.get('has_numbers', 0) and features.get('has_hyphens', 0):
        score += 0.1
    if features.get('suspicious_keywords', 0) > 2:
        score += 0.15
    if not features.get('is_common_tld', 0):
        score += 0.05
    
    # HTML-based scoring
    if features.get('form_count', 0) > 2:
        score += 0.1
    if features.get('password_inputs', 0) > 1:
        score += 0.15
    if features.get('suspicious_js_functions', 0) > 3:
        score += 0.2
    if features.get('external_scripts', 0) > 5:
        score += 0.1
    if features.get('text_to_html_ratio', 0) < 0.1:
        score += 0.1
    
    # Normalize score to 0-1 range
    score = min(score, 1.0)
    
    # Determine label
    if score >= 0.7:
        label = "High Risk"
    elif score >= 0.4:
        label = "Medium Risk"
    else:
        label = "Low Risk"
    
    return score, label


def enhanced_phishing_detection(url: str, domain: str, html_content: str = None) -> Dict[str, Any]:
    """Enhanced phishing detection using ML features."""
    # Extract features
    features = extract_advanced_features(url, domain, html_content)
    
    # Calculate ML score
    ml_score, ml_label = calculate_ml_score(features)
    
    return {
        "features": features,
        "ml_score": ml_score,
        "ml_label": ml_label,
        "feature_count": len(features),
        "high_risk_features": [k for k, v in features.items() if isinstance(v, (int, float)) and v > 0 and 'suspicious' in k.lower()]
    }