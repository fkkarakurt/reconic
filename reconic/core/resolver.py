"""Asynchronous DNS resolver with bounded concurrency and wildcard detection.

Subdomain discovery lives or dies on resolution throughput, so the resolver
fans out queries under a semaphore rather than one at a time. Wildcard
detection is essential: many domains resolve *any* label, which would otherwise
turn a brute-force run into thousands of false positives. We learn the wildcard
answer set up front and filter it out later.
"""

from __future__ import annotations

import asyncio
import secrets

import dns.asyncresolver
import dns.resolver
import httpx

# DNS-over-HTTPS JSON endpoints. Using these instead of the system resolver
# keeps target lookups off the operator's ISP/resolver during an anonymous scan.
_DOH_ENDPOINTS = (
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
)


class Resolver:
    def __init__(self, concurrency: int = 100, timeout: float = 5.0,
                 nameservers: list[str] | None = None,
                 doh: bool = False, proxy: str | None = None):
        self._sem = asyncio.Semaphore(max(1, concurrency))
        self._timeout = timeout
        self._doh = doh
        self._proxy = proxy
        self._resolver = dns.asyncresolver.Resolver()
        self._resolver.lifetime = timeout
        self._resolver.timeout = timeout
        if nameservers:
            self._resolver.nameservers = nameservers

    async def resolve(self, name: str, rdtype: str = "A") -> list[str]:
        """Return record values for ``name``/``rdtype``; empty list on any failure."""
        if self._doh:
            return await self._resolve_doh(name, rdtype)
        async with self._sem:
            try:
                answer = await self._resolver.resolve(name, rdtype)
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer,
                    dns.resolver.NoNameservers, dns.exception.Timeout):
                return []
            except Exception:
                return []
        return sorted(str(r).rstrip(".") for r in answer)

    async def _resolve_doh(self, name: str, rdtype: str) -> list[str]:
        """Resolve over HTTPS (through the proxy, if any) to avoid a DNS leak."""
        params = {"name": name, "type": rdtype}
        headers = {"accept": "application/dns-json"}
        async with self._sem:
            for endpoint in _DOH_ENDPOINTS:
                try:
                    async with httpx.AsyncClient(timeout=self._timeout,
                                                 proxy=self._proxy) as client:
                        resp = await client.get(endpoint, params=params,
                                                headers=headers)
                    if resp.status_code != 200:
                        continue
                    answers = resp.json().get("Answer", [])
                    values = [a["data"].rstrip(".") for a in answers
                              if "data" in a]
                    if values:
                        return sorted(values)
                    return []  # resolved, no matching records
                except Exception:
                    continue
        return []

    async def resolves(self, name: str) -> bool:
        return bool(await self.resolve(name, "A"))

    async def wildcard_ips(self, domain: str, probes: int = 3) -> set[str]:
        """Detect a wildcard DNS record by resolving random labels.

        Returns the set of IPs that random (non-existent) subdomains resolve to.
        If this set is non-empty the domain has a catch-all; any brute-force hit
        resolving to exactly these IPs is a false positive and should be dropped.
        """
        ips: set[str] = set()
        labels = [f"{secrets.token_hex(8)}.{domain}" for _ in range(probes)]
        results = await asyncio.gather(*(self.resolve(label, "A") for label in labels))
        for res in results:
            ips.update(res)
        return ips
