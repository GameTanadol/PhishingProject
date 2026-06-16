from urllib.parse import urlparse, urlunparse
import re
import idna
import tldextract


def _is_ip(host: str) -> bool:
    if not host:
        return False
    try:
        import ipaddress

        ipaddress.ip_address(host)
        return True
    except Exception:
        return False


def normalize_url(target: str):
    """Normalize input into a canonical HTTPS URL and domain.

    - Adds https:// if missing a scheme
    - Lowercases scheme and hostname
    - Converts Unicode domains via IDNA
    - Strips fragments
    - Returns (canonical_url, domain)
    """
    raw = target.strip()
    if not raw:
        raise ValueError("Empty input")

    # If scheme missing, default to HTTPS
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw):
        raw = "https://" + raw

    parsed = urlparse(raw)
    scheme = (parsed.scheme or "https").lower()
    netloc = parsed.netloc

    # Extract userinfo and port if present
    userinfo = ""
    hostport = netloc
    if "@" in netloc:
        userinfo, hostport = netloc.split("@", 1)
    host = hostport
    port = None
    if ":" in hostport:
        host, port = hostport.rsplit(":", 1)

    # IDNA for hostnames
    if host and not _is_ip(host):
        try:
            host = idna.encode(host).decode("ascii")
        except Exception:
            # If IDNA fails, leave host as-is
            host = host.lower()
    else:
        host = host

    host = host.lower()

    # Remove default ports
    if port:
        if (scheme == "https" and port == "443") or (scheme == "http" and port == "80"):
            port = None

    rebuilt_netloc = ""
    if userinfo:
        rebuilt_netloc += userinfo + "@"
    rebuilt_netloc += host
    if port:
        rebuilt_netloc += ":" + port

    path = parsed.path or "/"
    query = parsed.query

    canonical = urlunparse((scheme, rebuilt_netloc, path, "", query, ""))

    # Determine domain (registered) or IP
    if _is_ip(host):
        domain = host
    else:
        ext = tldextract.extract(host)
        if ext.top_domain_under_public_suffix:
            domain = ext.top_domain_under_public_suffix.lower()
        else:
            domain = host

    return canonical, domain

