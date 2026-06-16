"""
Advanced analysis functions for enhanced phishing detection.
"""
import re
import ssl
import socket
import hashlib
import math
from typing import Dict, Any, Optional, List, Tuple
from urllib.parse import urlparse, urljoin
import requests
from bs4 import BeautifulSoup


def calculate_url_entropy(url: str) -> float:
    """Calculate Shannon entropy of URL for randomness detection."""
    if not url:
        return 0.0
    
    # Count character frequencies
    char_counts = {}
    for char in url:
        char_counts[char] = char_counts.get(char, 0) + 1
    
    # Calculate entropy
    entropy = 0.0
    url_len = len(url)
    for count in char_counts.values():
        probability = count / url_len
        if probability > 0:
            entropy -= probability * math.log2(probability)
    
    return entropy


def analyze_ssl_certificate(domain: str) -> Dict[str, Any]:
    """Analyze SSL certificate for suspicious patterns."""
    result = {
        "valid": False,
        "self_signed": False,
        "expired": False,
        "issuer": None,
        "subject": None,
        "issues": []
    }
    
    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                
                result["valid"] = True
                result["issuer"] = cert.get("issuer")
                result["subject"] = cert.get("subject")
                
                # Check for self-signed certificate
                issuer = cert.get("issuer", [])
                subject = cert.get("subject", [])
                
                if issuer == subject:
                    result["self_signed"] = True
                    result["issues"].append("Self-signed certificate")
                
                # Check expiration
                import datetime
                not_after = cert.get("notAfter")
                if not_after:
                    expire_date = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                    if expire_date < datetime.datetime.now():
                        result["expired"] = True
                        result["issues"].append("Certificate expired")
                
    except Exception as e:
        result["issues"].append(f"SSL error: {str(e)}")
    
    return result


def analyze_redirect_chain(url: str, max_redirects: int = 10) -> Dict[str, Any]:
    """Analyze redirect chain for suspicious patterns."""
    result = {
        "redirects": [],
        "final_url": url,
        "redirect_count": 0,
        "suspicious": False,
        "issues": []
    }
    
    try:
        session = requests.Session()
        session.max_redirects = max_redirects
        
        response = session.get(url, timeout=15, allow_redirects=True)
        result["final_url"] = response.url
        result["redirect_count"] = len(response.history)
        
        # Check for suspicious redirect patterns
        for i, resp in enumerate(response.history):
            redirect_info = {
                "status": resp.status_code,
                "url": resp.url,
                "location": resp.headers.get("Location", "")
            }
            result["redirects"].append(redirect_info)
            
            # Check for suspicious patterns
            if "bit.ly" in resp.url or "tinyurl" in resp.url:
                result["issues"].append(f"Redirect {i+1}: URL shortener detected")
            
            if resp.status_code in [301, 302] and not resp.headers.get("Location"):
                result["issues"].append(f"Redirect {i+1}: Missing Location header")
        
        # Check for too many redirects
        if result["redirect_count"] > 5:
            result["suspicious"] = True
            result["issues"].append("Too many redirects")
            
    except Exception as e:
        result["issues"].append(f"Redirect analysis error: {str(e)}")
    
    return result


def detect_javascript_obfuscation(html_content: str) -> Dict[str, Any]:
    """Detect JavaScript obfuscation patterns."""
    result = {
        "obfuscated": False,
        "suspicious_patterns": [],
        "obfuscation_score": 0.0
    }
    
    if not html_content:
        return result
    
    # Common obfuscation patterns
    obfuscation_patterns = [
        r'eval\s*\(',  # eval() usage
        r'unescape\s*\(',  # unescape() usage
        r'String\.fromCharCode',  # Character code conversion
        r'atob\s*\(',  # Base64 decoding
        r'btoa\s*\(',  # Base64 encoding
        r'\\x[0-9a-fA-F]{2}',  # Hex encoding
        r'\\u[0-9a-fA-F]{4}',  # Unicode encoding
        r'[a-zA-Z_$][a-zA-Z0-9_$]*\s*=\s*[a-zA-Z_$][a-zA-Z0-9_$]*\s*\+\s*[a-zA-Z_$][a-zA-Z0-9_$]*',  # String concatenation
        r'function\s*\(\s*\)\s*\{[^}]*return[^}]*\}',  # Anonymous functions
    ]
    
    suspicious_count = 0
    total_js_blocks = 0
    
    # Extract JavaScript blocks
    script_pattern = r'<script[^>]*>(.*?)</script>'
    script_blocks = re.findall(script_pattern, html_content, re.DOTALL | re.IGNORECASE)
    
    for script_block in script_blocks:
        if script_block.strip():
            total_js_blocks += 1
            
            for pattern in obfuscation_patterns:
                matches = re.findall(pattern, script_block, re.IGNORECASE)
                if matches:
                    suspicious_count += len(matches)
                    result["suspicious_patterns"].append({
                        "pattern": pattern,
                        "matches": len(matches),
                        "sample": script_block[:200] + "..." if len(script_block) > 200 else script_block
                    })
    
    # Calculate obfuscation score
    if total_js_blocks > 0:
        result["obfuscation_score"] = suspicious_count / total_js_blocks
        result["obfuscated"] = result["obfuscation_score"] > 0.3
    
    return result


def analyze_form_behavior(html_content: str) -> Dict[str, Any]:
    """Analyze form behavior for suspicious patterns."""
    result = {
        "forms_found": 0,
        "suspicious_forms": 0,
        "password_fields": 0,
        "suspicious_actions": [],
        "issues": []
    }
    
    if not html_content:
        return result
    
    try:
        soup = BeautifulSoup(html_content, 'html.parser')
        forms = soup.find_all('form')
        result["forms_found"] = len(forms)
        
        for form in forms:
            form_suspicious = False
            
            # Check for password fields
            password_fields = form.find_all('input', {'type': 'password'})
            result["password_fields"] += len(password_fields)
            
            # Check form action
            action = form.get('action', '')
            if action:
                # Check for suspicious action URLs
                if 'http://' in action and not action.startswith('http://'):
                    form_suspicious = True
                    result["suspicious_actions"].append(f"Mixed content form action: {action}")
                
                if not action.startswith(('http://', 'https://', '/')):
                    form_suspicious = True
                    result["suspicious_actions"].append(f"Relative form action: {action}")
            
            # Check for hidden fields with suspicious names
            hidden_fields = form.find_all('input', {'type': 'hidden'})
            for field in hidden_fields:
                name = field.get('name', '').lower()
                value = field.get('value', '')
                
                if any(suspicious in name for suspicious in ['token', 'session', 'csrf', 'authenticity']):
                    if len(value) > 50:  # Long tokens might be suspicious
                        form_suspicious = True
                        result["suspicious_actions"].append(f"Long token in hidden field: {name}")
            
            # Check for JavaScript form submission
            onclick = form.get('onsubmit', '')
            if onclick and ('javascript:' in onclick or 'eval(' in onclick):
                form_suspicious = True
                result["suspicious_actions"].append("JavaScript form submission detected")
            
            if form_suspicious:
                result["suspicious_forms"] += 1
        
        # Overall assessment
        if result["suspicious_forms"] > 0:
            result["issues"].append(f"{result['suspicious_forms']} suspicious forms detected")
        
        if result["password_fields"] > 2:
            result["issues"].append("Multiple password fields detected")
            
    except Exception as e:
        result["issues"].append(f"Form analysis error: {str(e)}")
    
    return result


def analyze_dns_records(domain: str) -> Dict[str, Any]:
    """Analyze DNS records for suspicious patterns."""
    result = {
        "mx_records": [],
        "txt_records": [],
        "ns_records": [],
        "issues": [],
        "suspicious": False
    }
    
    try:
        import dns.resolver
        
        # Check MX records
        try:
            mx_records = dns.resolver.resolve(domain, 'MX')
            for mx in mx_records:
                result["mx_records"].append(str(mx))
        except:
            result["issues"].append("No MX records found")
        
        # Check TXT records
        try:
            txt_records = dns.resolver.resolve(domain, 'TXT')
            for txt in txt_records:
                result["txt_records"].append(str(txt))
        except:
            pass
        
        # Check NS records
        try:
            ns_records = dns.resolver.resolve(domain, 'NS')
            for ns in ns_records:
                result["ns_records"].append(str(ns))
        except:
            result["issues"].append("No NS records found")
        
        # Check for suspicious patterns
        if not result["mx_records"] and not result["txt_records"]:
            result["suspicious"] = True
            result["issues"].append("No email-related DNS records")
        
        # Check for suspicious NS records
        for ns in result["ns_records"]:
            if any(suspicious in ns.lower() for suspicious in ['free', 'temp', 'dynamic']):
                result["suspicious"] = True
                result["issues"].append(f"Suspicious NS record: {ns}")
                
    except Exception as e:
        result["issues"].append(f"DNS analysis error: {str(e)}")
    
    return result


def calculate_visual_similarity(official_url: str, candidate_url: str) -> Optional[float]:
    """Calculate visual similarity between two URLs (placeholder for advanced implementation)."""
    # This is a simplified version - in production, you'd use:
    # - Screenshot comparison
    # - Logo detection
    # - Layout analysis
    # - CSS structure comparison
    
    try:
        # Simple URL structure similarity
        official_parsed = urlparse(official_url)
        candidate_parsed = urlparse(candidate_url)
        
        # Compare domain structure
        official_domain_parts = official_parsed.netloc.split('.')
        candidate_domain_parts = candidate_parsed.netloc.split('.')
        
        # Simple similarity based on domain structure
        if len(official_domain_parts) == len(candidate_domain_parts):
            similar_parts = sum(1 for a, b in zip(official_domain_parts, candidate_domain_parts) if a == b)
            similarity = similar_parts / len(official_domain_parts)
            return similarity
        
        return 0.0
        
    except Exception:
        return None


def comprehensive_analysis(url: str, domain: str, html_content: str = None) -> Dict[str, Any]:
    """Perform comprehensive analysis of a URL/domain."""
    result = {
        "url_entropy": calculate_url_entropy(url),
        "ssl_analysis": analyze_ssl_certificate(domain),
        "redirect_analysis": analyze_redirect_chain(url),
        "dns_analysis": analyze_dns_records(domain),
        "javascript_analysis": detect_javascript_obfuscation(html_content or ""),
        "form_analysis": analyze_form_behavior(html_content or ""),
    }
    
    # Calculate overall suspicious score
    suspicious_indicators = 0
    
    if result["url_entropy"] > 4.5:
        suspicious_indicators += 1
    
    if result["ssl_analysis"]["issues"]:
        suspicious_indicators += 1
    
    if result["redirect_analysis"]["suspicious"]:
        suspicious_indicators += 1
    
    if result["dns_analysis"]["suspicious"]:
        suspicious_indicators += 1
    
    if result["javascript_analysis"]["obfuscated"]:
        suspicious_indicators += 1
    
    if result["form_analysis"]["suspicious_forms"] > 0:
        suspicious_indicators += 1
    
    result["suspicious_score"] = suspicious_indicators / 6.0
    result["overall_assessment"] = "High Risk" if result["suspicious_score"] > 0.5 else "Low Risk"
    
    return result