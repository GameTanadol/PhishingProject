from typing import Dict, Any
from urllib.parse import quote

from ..utils.http import fetch_json


def check_phishstats_url(url: str) -> Dict[str, Any]:
    """Check PhishStats API for a URL (FREE - no API key required).

    Uses API: GET https://phishstats.info/api/check?url={url}
    """
    result = {
        "name": "PhishStats",
        "category": "provider",
        "hit": False,
        "details": {},
    }
    
    try:
        # PhishStats API endpoint (free, no API key required)
        encoded_url = quote(url, safe='')
        api_url = f"https://phishstats.info/api/check?url={encoded_url}"
        
        data, status, err = fetch_json(api_url, timeout=15)
        
        if err:
            result["details"] = {"error": err, "status": status}
            return result
            
        if not isinstance(data, dict):
            result["details"] = {"error": "Invalid JSON response", "status": status}
            return result
            
        # Check if URL is flagged as phishing
        is_phishing = data.get("is_phishing", False)
        confidence = data.get("confidence", 0)
        
        if is_phishing:
            result["hit"] = True
            result["details"] = {
                "is_phishing": is_phishing,
                "confidence": confidence,
                "source": data.get("source", "phishstats"),
                "last_seen": data.get("last_seen", "unknown")
            }
        else:
            result["details"] = {
                "is_phishing": is_phishing,
                "confidence": confidence
            }
            
    except Exception as e:
        result["details"] = {"error": str(e)}
        
    return result