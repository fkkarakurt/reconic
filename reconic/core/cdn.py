"""CDN / edge-network IP attribution.

Scanning a domain that sits behind a CDN scans the *edge*, not the origin — open
ports and banners describe the CDN, not the target. Reconic uses this module to
(a) label such results honestly and (b) drive origin discovery, where a host or
record that resolves outside the CDN's ranges is a candidate for the real
server behind the proxy. Ranges are the major providers' published blocks; the
list is intentionally small and high-confidence rather than exhaustive.
"""

from __future__ import annotations

import ipaddress

# provider -> CIDR blocks (IPv4/IPv6). Cloudflare's are published and stable;
# the others cover the most common edges seen in the wild.
_CDN_RANGES: dict[str, list[str]] = {
    "Cloudflare": [
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
        "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
        "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
        "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
    ],
    "Fastly": ["151.101.0.0/16", "199.232.0.0/16"],
    "CloudFront": [
        "13.32.0.0/15", "13.224.0.0/14", "52.84.0.0/15", "54.182.0.0/16",
        "54.192.0.0/16", "54.230.0.0/16", "143.204.0.0/16", "99.84.0.0/16",
        "205.251.192.0/19", "204.246.164.0/22",
    ],
    "Akamai": ["23.192.0.0/11", "104.64.0.0/10", "184.24.0.0/13", "2.16.0.0/13"],
    "GitHub Pages": ["185.199.108.0/22"],
}

# Pre-parse once at import for fast membership tests.
_PARSED: list[tuple[str, ipaddress._BaseNetwork]] = []
for _provider, _cidrs in _CDN_RANGES.items():
    for _cidr in _cidrs:
        _PARSED.append((_provider, ipaddress.ip_network(_cidr)))


def cdn_for_ip(ip: str) -> str | None:
    """Return the CDN/edge provider owning ``ip``, or None."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for provider, network in _PARSED:
        if addr.version == network.version and addr in network:
            return provider
    return None


def is_cdn(ip: str) -> bool:
    return cdn_for_ip(ip) is not None
