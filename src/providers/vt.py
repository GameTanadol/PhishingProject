import base64
import time
from typing import Dict, Any, Optional, Tuple

from ..utils.http import post_form, fetch_json


def _b64url(s: str) -> str:
    """Encode string to base64url format."""
    return base64.urlsafe_b64encode(s.encode("utf-8")).decode("ascii").strip("=")


def _submit_url_for_analysis(url: str, headers: Dict[str, str]) -> Tuple[Optional[str], Optional[str]]:
    """Submit URL for analysis and get analysis ID.
    
    Returns:
        Tuple of (analysis_id, error_message)
    """
    data, status, err = post_form(
        "https://www.virustotal.com/api/v3/urls",
        {"url": url},
        headers=headers,
        timeout=15
    )
    
    if err or not isinstance(data, dict):
        return None, f"Submit failed: {err or f'HTTP {status}'}"
        
    try:
        analysis_id = data.get("data", {}).get("id")
        if not analysis_id:
            return None, "No analysis ID in response"
        return analysis_id, None
    except Exception as e:
        return None, f"Failed to parse response: {str(e)}"


def check_vt_url(url: str, api_key: str) -> Dict[str, Any]:
    """Check URL on VirusTotal v3.
    
    1. Submit URL for analysis to get latest results
    2. Wait for analysis to complete (up to 3 retries)
    3. Get detailed analysis results
    
    Args:
        url: URL to check
        api_key: VirusTotal API key
        
    Returns:
        Dict containing:
        - hit: bool - True if threats detected
        - weight: int - Score weight (0-60)
        - details: Dict with analysis stats and additional info
    """
    result = {
        "name": "VirusTotal",
        "category": "provider",
        "hit": False,
        "weight": 0,
        "details": {},
    }
    
    if not api_key:
        result["details"] = {"error": "Missing VT API key"}
        return result

    headers = {"x-apikey": api_key}
    
    # Step 1: Submit URL for analysis
    analysis_id, submit_error = _submit_url_for_analysis(url, headers)
    if submit_error:
        result["details"] = {"error": submit_error}
        return result
        
    # Step 2: Wait for analysis to complete (max 3 retries)
    analysis_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
    max_retries = 3
    status = "queued"
    
    while max_retries > 0 and status in ["queued", "in-progress"]:
        data, http_status, err = fetch_json(analysis_url, headers=headers, timeout=15)
        if err or not isinstance(data, dict):
            result["details"] = {"error": f"Analysis status check failed: {err or f'HTTP {http_status}'}"}
            return result
            
        attributes = data.get("data", {}).get("attributes", {})
        status = attributes.get("status", "")
        
        if status in ["queued", "in-progress"]:
            time.sleep(3)  # Wait before retry
            max_retries -= 1
    
    if status not in ["completed", "trusted-verdict"]:
        result["details"] = {"error": f"Analysis not completed. Status: {status}"}
        return result
    
    # Step 3: Get URL report
    url_id = _b64url(url)
    data, status, err = fetch_json(
        f"https://www.virustotal.com/api/v3/urls/{url_id}",
        headers=headers,
        timeout=15
    )
    if err or not isinstance(data, dict):
        result["details"] = {"error": f"Failed to get URL report: {err or f'HTTP {status}'}"}
        return result

    try:
        attributes = data.get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})
        reputation = attributes.get("reputation", 0)
        
        # Get analysis counts and details
        stats = attributes.get("last_analysis_stats", {})
        last_analysis = attributes.get("last_analysis_results", {})
        
        # Initialize counters
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        harmless = int(stats.get("harmless", 0) or 0)
        total_scanners = sum(int(v or 0) for v in stats.values())
        
        # Collect detailed vendor results
        vendor_results = []
        categories = attributes.get("categories", {})
        
        for vendor, details in last_analysis.items():
            category = details.get("category", "")
            result_type = details.get("result", "")
            
            if category in ["malicious", "suspicious"]:
                vendor_results.append({
                    "vendor": vendor,
                    "category": category,
                    "result": result_type
                })
        
        # Sort vendors by name
        vendor_results.sort(key=lambda x: x["vendor"])
        
        result["details"] = {
            "summary": f"{malicious}/{total_scanners} security vendors flagged as malicious",
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "total_scanners": total_scanners,
            "reputation": reputation,
            "categories": categories,
            "detections": vendor_results  # Detailed per-vendor results
        }
        # Determine hit and weight based on multiple factors
        total_engines = malicious + suspicious + harmless
        if total_engines > 0:
            malicious_ratio = (malicious + suspicious) / total_engines
            
            # Strong signals for phishing/malicious
            phishing_detected = any(
                "phish" in r["result"].lower() 
                for r in vendor_results
            )
            
            is_high_risk = any([
                malicious >= 5,                     # Multiple detections
                suspicious >= 5,                    # Multiple suspicious flags
                malicious_ratio >= 0.15,           # High ratio of detections
                reputation <= -50,                  # Very poor reputation
                phishing_detected                   # Explicit phishing detection
            ])
            
            if is_high_risk:
                result["hit"] = True
                result["weight"] = 60
            elif malicious > 0 or suspicious > 0:
                result["hit"] = True
                result["weight"] = 30  # Lower weight for fewer detections
                
    except Exception as e:
        result["details"] = {
            "error": f"Failed to process results: {str(e)}",
            "raw_stats": stats
        }
    
    return result

