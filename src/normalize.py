import ipaddress
import re
from typing import Tuple
from urllib.parse import urlparse, urlunparse

import idna
import tldextract

_VALID_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$",
    re.IGNORECASE,
)


def _is_ip(host: str) -> bool:
    if not host:
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except Exception:
        return False


def _refang(raw: str) -> str:
    """Convert defanged URLs commonly shared in threat intel (hxxps://, [.]) back to normal."""
    s = raw.strip()
    s = re.sub(r"^hxxps://", "https://", s, flags=re.IGNORECASE)
    s = re.sub(r"^hxxp://", "http://", s, flags=re.IGNORECASE)
    s = s.replace("[.]", ".").replace("(.)", ".")
    return s


def normalize_url(target: str) -> Tuple[str, str]:
    """Normalize input into a canonical HTTP/HTTPS URL and registrable domain.

    - Refangs defanged URLs (hxxps://, [.])
    - Adds https:// if missing a scheme
    - Validates scheme (http/https) and hostname (rejects spaces/garbage)
    - Lowercases scheme and hostname, strips trailing FQDN dot
    - Converts Unicode domains via IDNA (punycode)
    - Strips fragments and default ports
    - Returns (canonical_url, domain)
    """
    raw = _refang(target or "")
    if not raw:
        raise ValueError("Empty input")
    if any(ch.isspace() for ch in raw):
        raise ValueError(f"Invalid URL/domain (contains whitespace): {target!r}")

    # If scheme missing, default to HTTPS
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw):
        raw = "https://" + raw

    parsed = urlparse(raw)
    scheme = (parsed.scheme or "https").lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {scheme!r}")

    netloc = (parsed.netloc or "").strip()
    if not netloc:
        raise ValueError(f"Missing hostname in URL: {target!r}")

    # Extract userinfo, host, and port (IPv6-safe)
    userinfo = ""
    hostport = netloc
    if "@" in netloc:
        userinfo, hostport = netloc.split("@", 1)

    host = hostport
    port = None
    if hostport.startswith("["):
        # IPv6 literal, e.g. [2001:db8::1]:8080
        end_bracket = hostport.find("]")
        if end_bracket == -1:
            raise ValueError(f"Invalid IPv6 host: {hostport!r}")
        host = hostport[: end_bracket + 1]
        rest = hostport[end_bracket + 1 :]
        if rest.startswith(":"):
            port = rest[1:]
    elif ":" in hostport:
        host, port = hostport.rsplit(":", 1)

    if port and not port.isdigit():
        raise ValueError(f"Invalid port: {port!r}")

    host = host.strip().rstrip(".")
    if not host:
        raise ValueError(f"Empty hostname in URL: {target!r}")

    # IDNA for non-IP hostnames
    is_ip = _is_ip(host)
    if not is_ip:
        try:
            host = idna.encode(host).decode("ascii").lower()
        except Exception:
            host = host.lower()
        if not _VALID_HOST_RE.match(host):
            raise ValueError(f"Invalid domain/hostname: {host!r}")
    else:
        host = host.lower()

    # Remove default ports
    if port:
        if (scheme == "https" and port == "443") or (scheme == "http" and port == "80"):
            port = None

    rebuilt_netloc = f"{userinfo}@" if userinfo else ""
    rebuilt_netloc += host
    if port:
        rebuilt_netloc += f":{port}"

    path = parsed.path or "/"
    query = parsed.query
    canonical = urlunparse((scheme, rebuilt_netloc, path, "", query, ""))

    # Determine registrable domain (handles .co.th / .th / .in.th properly) or IP
    if is_ip:
        domain = host.strip("[]")
    else:
        ext = tldextract.extract(host)
        reg = getattr(ext, "top_domain_under_public_suffix", "") or getattr(
            ext, "registered_domain", ""
        )
        domain = reg.lower() if reg else host

    return canonical, domain