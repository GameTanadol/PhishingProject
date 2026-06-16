from typing import Dict, Any
from urllib.parse import quote

from ..utils.http import fetch_json


def check_scumware_url(url: str) -> Dict[str, Any]:
    """Check SCUMWARE.org for a URL (FREE - no API key required).

    Uses API: GET https://www.scumware.org/search?q={url}
    """
    result = {
        "name": "SCUMWARE",
        "category": "provider",
        "hit": False,
        "details": {},
    }
    
    try:
        # SCUMWARE.org search endpoint (free, no API key required)
        encoded_url = quote(url, safe='')
        api_url = f"https://www.scumware.org/search?q={encoded_url}"
        
        data, status, err = fetch_json(api_url, timeout=15)
        
        if err:
            result["details"] = {"error": err, "status": status}
            return result
            
        # SCUMWARE returns HTML, so we need to check if URL is found in results
        if isinstance(data, str):
            # Simple check: if URL appears in the response, it might be flagged
            if url.lower() in data.lower() or "threat" in data.lower():
                result["hit"] = True
                result["details"] = {
                    "found": True,
                    "source": "scumware.org",
                    "note": "URL found in SCUMWARE database"
                }
            else:
                result["details"] = {
                    "found": False,
                    "source": "scumware.org"
                }
        else:
            result["details"] = {"error": "Unexpected response format", "status": status}
            
    except Exception as e:
        result["details"] = {"error": str(e)}
        
    return result