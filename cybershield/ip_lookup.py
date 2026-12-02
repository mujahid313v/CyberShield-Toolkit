"""IP address geolocation and information lookup module."""

import ipaddress
from typing import Any

import requests

API_BASE_URL = "https://ipapi.co"
TIMEOUT_SECONDS = 10


def lookup_ip(ip: str) -> dict[str, Any]:
    """Look up geolocation and network info for a given IP address."""
    if not ip or not isinstance(ip, str):
        raise ValueError("IP address cannot be empty.")

    ip_str = ip.strip()

    # 1. Validate IP format using ipaddress module BEFORE network call
    try:
        parsed_ip = ipaddress.ip_address(ip_str)
    except ValueError as e:
        raise ValueError(f"Invalid IP address format: {ip_str}") from e

    # 2. Reject loopback, reserved, multicast, unspecified, and private addresses locally
    if parsed_ip.is_loopback:
        raise ValueError(f"IP address '{ip_str}' is a loopback address (localhost).")
    if parsed_ip.is_reserved:
        raise ValueError(f"IP address '{ip_str}' is a reserved network address.")
    if parsed_ip.is_multicast:
        raise ValueError(f"IP address '{ip_str}' is a multicast address.")
    if parsed_ip.is_unspecified:
        raise ValueError(f"IP address '{ip_str}' is an unspecified address.")
    if parsed_ip.is_private:
        raise ValueError(
            f"IP address '{ip_str}' is a private network address (cannot be geolocated publicly)."
        )

    url = f"{API_BASE_URL}/{ip_str}/json/"
    headers = {"User-Agent": "CyberShield-Toolkit/1.0.0"}

    try:
        response = requests.get(url, headers=headers, timeout=TIMEOUT_SECONDS)
    except requests.exceptions.Timeout as e:
        raise TimeoutError("API request timed out after 10 seconds.") from e
    except requests.exceptions.ConnectionError as e:
        raise ConnectionError(
            "Failed to connect to IP lookup service. Check your internet connection."
        ) from e
    except requests.exceptions.RequestException as e:
        raise RuntimeError(f"Network error during IP lookup: {e}") from e

    # Handle rate limiting (HTTP 429) and non-200 responses
    if response.status_code == 429:
        raise RuntimeError(
            "API rate limit exceeded (HTTP 429). Please try again later."
        )
    if response.status_code != 200:
        raise RuntimeError(
            f"API returned non-success status code: {response.status_code}"
        )

    try:
        data = response.json()
    except Exception as e:
        raise ValueError("Failed to parse JSON response from IP lookup API.") from e

    if data.get("error"):
        reason = data.get("reason", "Unknown API error")
        raise RuntimeError(f"IP lookup error: {reason}")

    # Extract required fields with "N/A" fallback
    return {
        "ip": data.get("ip", ip_str),
        "country": data.get("country_name", "N/A") or "N/A",
        "city": data.get("city", "N/A") or "N/A",
        "isp": data.get("asn", "N/A") or "N/A",
        "org": data.get("org", "N/A") or "N/A",
        "timezone": data.get("timezone", "N/A") or "N/A",
    }
