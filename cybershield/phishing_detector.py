"""Rule-based phishing URL detector module."""

import ipaddress
import re
from urllib.parse import urlparse

import tldextract

SUSPICIOUS_TLDS = {
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "xyz",
    "top",
    "work",
    "click",
    "loan",
    "bid",
    "stream",
    "download",
    "party",
    "cc",
    "su",
}


def analyze_url(url: str) -> dict[str, any]:
    """Analyze a URL for phishing indicators using heuristic rules."""
    if not url or not isinstance(url, str):
        return {
            "score": 0,
            "risk": "Low",
            "reasons": ["URL cannot be empty."],
        }

    # Handle missing scheme gracefully by prepending https:// for parsing if needed
    raw_url = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw_url):
        parse_target = "https://" + raw_url
    else:
        parse_target = raw_url

    try:
        parsed = urlparse(parse_target)
    except Exception:
        return {
            "score": 100,
            "risk": "High",
            "reasons": ["Malformed URL that cannot be parsed safely."],
        }

    score = 0
    reasons: list[str] = []

    netloc = parsed.netloc.lower()

    # Remove port if present
    if ":" in netloc and not netloc.startswith("["):
        host = netloc.split(":")[0]
    else:
        host = netloc

    # 1. Missing HTTPS (if scheme was http or implicit)
    if parsed.scheme != "https":
        score += 15
        reasons.append("URL does not use secure HTTPS protocol.")

    # 2. IP address as host
    # Clean brackets if IPv6
    clean_host = host.strip("[]")
    try:
        ipaddress.ip_address(clean_host)
        score += 35
        reasons.append("Host is a raw IP address instead of a domain name.")
    except ValueError:
        pass

    # 3. '@' symbol in URL (user credential redirection trick)
    if "@" in raw_url:
        score += 30
        reasons.append(
            "URL contains '@' symbol, which can obscure the true destination."
        )

    # 4. Excessively long URL (> 75 chars)
    if len(raw_url) > 75:
        score += 15
        reasons.append(f"URL is unusually long ({len(raw_url)} characters).")

    # 5. Punycode / IDN homograph detection (xn--)
    if "xn--" in host:
        score += 25
        reasons.append(
            "URL contains punycode (xn--) which may indicate IDN homograph spoofing."
        )

    # 6. Use tldextract for domain analysis
    try:
        extracted = tldextract.extract(parse_target)
        subdomain = extracted.subdomain.lower()
        domain = extracted.domain.lower()
        suffix = extracted.suffix.lower()

        # Suspicious TLD
        if suffix in SUSPICIOUS_TLDS:
            score += 20
            reasons.append(f"Domain uses a frequently abused TLD (.{suffix}).")

        # Too many subdomains (> 2)
        if subdomain:
            sub_parts = [p for p in subdomain.split(".") if p]
            if len(sub_parts) > 2:
                score += 15
                reasons.append(
                    f"Excessive number of subdomains detected ({len(sub_parts)})."
                )

        # Excessive hyphens or digits in domain/host
        if domain.count("-") > 2:
            score += 15
            reasons.append("Domain name contains an excessive number of hyphens.")

    except Exception:
        # Fallback basic checks if tldextract encounters issues
        if any(tld in host for tld in SUSPICIOUS_TLDS):
            score += 20
            reasons.append("URL contains a suspicious top-level domain.")

    # Clamp score between 0 and 100
    score = max(0, min(100, score))

    # Determine risk label
    if score >= 50:
        risk = "High"
    elif score >= 25:
        risk = "Medium"
    else:
        risk = "Low"

    if not reasons:
        reasons.append("No obvious phishing indicators detected.")

    return {
        "score": score,
        "risk": risk,
        "reasons": reasons,
    }
