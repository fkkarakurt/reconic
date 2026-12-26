"""Passive subdomain sources.

Each source is an async function ``(transport, domain) -> set[str]`` that queries
a free, keyless public dataset and returns hostnames under ``domain``. Every
request rides the shared stealth transport, so rate limiting, identity rotation
and WAF adaptation apply here too. Sources fail soft: a dead or rate-limited
provider returns an empty set instead of breaking the run.
"""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Awaitable, Callable

from reconic.core.transport import Transport

Source = Callable[[Transport, str], Awaitable[set[str]]]

_HOST_RE = re.compile(r"[\w.*-]+", re.ASCII)


def _clean(names: object, domain: str) -> set[str]:
    """Normalise an iterable of raw names into in-scope lowercase hostnames."""
    out: set[str] = set()
    suffix = f".{domain}"
    if not isinstance(names, (list, tuple, set)):
        return out
    for raw in names:
        if not isinstance(raw, str):
            continue
        for token in raw.replace("\n", ",").split(","):
            host = token.strip().lower().lstrip("*.").rstrip(".")
            if host == domain or host.endswith(suffix):
                if _HOST_RE.fullmatch(host):
                    out.add(host)
    return out


async def from_crtsh(transport: Transport, domain: str) -> set[str]:
    # Pass the query via params so httpx percent-encodes the leading wildcard
    # exactly once (a literal "%25" in the URL string gets double-encoded).
    # crt.sh is the richest source but notoriously flaky (frequent 502/503 under
    # load), so retry with backoff before giving up. Timeouts are kept tight so
    # a hanging crt.sh cannot stall the whole discovery phase.
    for attempt in range(3):
        resp = await transport.get(
            "https://crt.sh/",
            params={"q": f"%.{domain}", "output": "json"},
            timeout=15.0,
        )
        if resp and resp.status == 200 and resp.text.lstrip().startswith("["):
            try:
                data = json.loads(resp.text)
            except ValueError:
                return set()
            names: list[str] = []
            for entry in data:
                names.append(entry.get("name_value", ""))
                names.append(entry.get("common_name", ""))
            return _clean(names, domain)
        if attempt < 2:  # don't sleep after the final attempt
            await asyncio.sleep(1.0 * (attempt + 1))
    return set()


async def from_hackertarget(transport: Transport, domain: str) -> set[str]:
    resp = await transport.get(f"https://api.hackertarget.com/hostsearch/?q={domain}")
    if not resp or resp.status != 200 or "API count exceeded" in resp.text:
        return set()
    hosts = [line.split(",")[0] for line in resp.text.splitlines() if line]
    return _clean(hosts, domain)


async def from_certspotter(transport: Transport, domain: str) -> set[str]:
    url = (
        f"https://api.certspotter.com/v1/issuances?domain={domain}"
        "&include_subdomains=true&expand=dns_names"
    )
    resp = await transport.get(url)
    if not resp or resp.status != 200:
        return set()
    try:
        data = json.loads(resp.text)
    except ValueError:
        return set()
    names: list[str] = []
    for cert in data:
        names.extend(cert.get("dns_names", []))
    return _clean(names, domain)


async def from_rapiddns(transport: Transport, domain: str) -> set[str]:
    resp = await transport.get(f"https://rapiddns.io/subdomain/{domain}?full=1")
    if not resp or resp.status != 200:
        return set()
    # Pull candidate hostnames straight out of the HTML table cells.
    candidates = re.findall(rf"[\w.-]+\.{re.escape(domain)}", resp.text)
    return _clean(candidates, domain)


async def from_wayback(transport: Transport, domain: str) -> set[str]:
    # Historical URLs from the Wayback Machine often expose subdomains that no
    # longer appear in live datasets. We ask only for distinct hostnames.
    resp = await transport.get(
        "http://web.archive.org/cdx/search/cdx",
        params={
            "url": f"*.{domain}/*",
            "output": "json",
            "fl": "original",
            "collapse": "urlkey",
            "limit": "20000",
        },
        timeout=40.0,
    )
    if not resp or resp.status != 200:
        return set()
    try:
        rows = json.loads(resp.text)
    except ValueError:
        return set()
    hosts: set[str] = set()
    for row in rows[1:]:  # first row is the column header
        url = row[0] if isinstance(row, list) and row else ""
        m = re.search(r"https?://([^/:]+)", url)
        if m:
            hosts.add(m.group(1))
    return _clean(hosts, domain)


async def from_urlscan(transport: Transport, domain: str) -> set[str]:
    resp = await transport.get(
        "https://urlscan.io/api/v1/search/",
        params={"q": f"domain:{domain}", "size": "10000"},
    )
    if not resp or resp.status != 200:
        return set()
    try:
        data = json.loads(resp.text)
    except ValueError:
        return set()
    hosts: set[str] = set()
    for result in data.get("results", []):
        page = result.get("page", {})
        for key in ("domain", "apex_domain"):
            if page.get(key):
                hosts.add(page[key])
    return _clean(hosts, domain)


SOURCES: dict[str, Source] = {
    "crtsh": from_crtsh,
    "hackertarget": from_hackertarget,
    "certspotter": from_certspotter,
    "rapiddns": from_rapiddns,
    "wayback": from_wayback,
    "urlscan": from_urlscan,
}
