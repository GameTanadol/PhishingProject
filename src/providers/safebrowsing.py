from typing import Dict, Any, List
import re
from urllib.parse import urlparse

from ..utils.http import post_json


def is_valid_url(url: str) -> bool:
    """Check if the URL is valid."""
    try:
        result = urlparse(url)
        return all([result.scheme in ['http', 'https'], result.netloc])
    except:
        return False


def check_safe_browsing_v4(url: str, api_key: str) -> Dict[str, Any]:
    """Check Google Safe Browsing v4 for a URL.
    
    Args:
        url: The URL to check
        api_key: Google Safe Browsing API key
        
    Returns:
        Dict with results containing:
        - hit: bool - True if threat found
        - weight: int - Score weight (60 if threat found)
        - details: dict - Additional information about threats
    """
    result = {
        "name": "Google Safe Browsing",
        "category": "provider",
        "hit": False,
        "weight": 0,
        "details": {},
    }
    
    # Validate API key format (should be a valid API key format)
    if not api_key or not re.match(r'^AIza[0-9A-Za-z\-_]{35}$', api_key):
        result["details"] = {"error": "Invalid or missing Safe Browsing API key"}
        return result
        
    # Validate URL
    if not is_valid_url(url):
        result["details"] = {"error": "Invalid URL format"}
        return result

    # All possible threat types
    threat_types = [
        "MALWARE",
        "SOCIAL_ENGINEERING",
        "UNWANTED_SOFTWARE",
        "POTENTIALLY_HARMFUL_APPLICATION",
        "THREAT_TYPE_UNSPECIFIED"
    ]
    
    body = {
        "client": {
            "clientId": "pd-cli",
            "clientVersion": "1.0.0"
        },
        "threatInfo": {
            "threatTypes": threat_types,
            "platformTypes": ["WINDOWS", "LINUX", "ANDROID", "IOS", "ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    try:
        endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
        data, status, err = post_json(endpoint, body, timeout=15)
        
        if err:
            result["details"] = {
                "error": err,
                "status": status,
                "message": "API request failed"
            }
            return result

        if status != 200:
            result["details"] = {
                "error": f"HTTP {status}",
                "message": "Unexpected API response"
            }
            return result

        if not isinstance(data, dict):
            result["details"] = {"error": "Invalid API response format"}
            return result

        matches = data.get("matches", [])
        if matches:
            result["hit"] = True
            result["weight"] = 60
            
            # Collect detailed threat information
            threats_info = {}
            for match in matches:
                threat_type = match.get("threatType", "UNKNOWN")
                platform = match.get("platformType", "UNKNOWN")
                if threat_type not in threats_info:
                    threats_info[threat_type] = {
                        "platforms": set(),
                        "count": 0
                    }
                threats_info[threat_type]["platforms"].add(platform)
                threats_info[threat_type]["count"] += 1

            # Format threat information for output
            formatted_threats = {}
            for threat_type, info in threats_info.items():
                formatted_threats[threat_type] = {
                    "platforms": list(sorted(info["platforms"])),
                    "count": info["count"]
                }

            result["details"] = {
                "threatTypes": list(sorted(threats_info.keys())),
                "threatDetails": formatted_threats
            }

    except Exception as e:
        result["details"] = {
            "error": str(e),
            "message": "Unexpected error during API request"
        }

    return result

