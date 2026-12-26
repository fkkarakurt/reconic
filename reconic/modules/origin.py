"""Origin discovery — seeing past the CDN.

When a target is fronted by a CDN/WAF, the interesting server is the *origin*
hidden behind it. Hitting the origin IP directly can bypass the WAF entirely, so
finding it is high value. This module does it with keyless signals only:

* the apex / www A and AAAA records, if they fall outside CDN ranges;
* every discovered subdomain whose IP is not a CDN edge (a classic leak — one
  unproxied host exposes the whole origin network);
* the IPs of MX hosts, which are almost never proxied and often share the
  origin's network.

Any non-CDN IP surfaced while the apex is CDN-fronted is reported as an origin
candidate to probe directly. Detection is passive: DNS lookups only.
"""

from __future__ import annotations

import asyncio

from reconic.core import cdn
from reconic.core.model import Finding, Target
from reconic.core.resolver import Resolver
from reconic.core.transport import Transport
from reconic.modules import register
from reconic.modules.base import Module


@register
class OriginModule(Module):
    name = "origin"
    description = "Discover origin IPs hidden behind a CDN/WAF"
    order = 25
    needs_transport = False

    async def run(self, target: Target, transport: Transport | None) -> None:
        resolver = Resolver(timeout=min(5.0, self.settings.timeout),
                            doh=self.settings.doh, proxy=self.settings.egress_proxy())
        apex = target.domain

        apex_ips = await resolver.resolve(apex, "A")
        apex_ips += await resolver.resolve(apex, "AAAA")
        fronting = {cdn.cdn_for_ip(ip) for ip in apex_ips} - {None}
        fronted = bool(fronting)
        if fronted:
            target.meta["cdn"] = sorted(fronting)[0]

        # Collect candidate non-CDN IPs and where each came from.
        candidates: dict[str, str] = {}

        for ip in apex_ips:
            if not cdn.is_cdn(ip):
                candidates.setdefault(ip, f"apex {apex}")

        for f in target.of_kind("subdomain"):
            for ip in f.data.get("ips", []):
                if not cdn.is_cdn(ip):
                    candidates.setdefault(ip, f"subdomain {f.value}")

        # MX hosts: only those within the target's own domain are an origin
        # signal. Third-party mail (Zoho, Google, Outlook...) is not an origin,
        # so an MX pointing off-domain is ignored to avoid false positives.
        mx_hosts = [
            host
            for f in target.of_kind("dns_record")
            if f.data.get("type") == "MX" and f.data.get("record")
            for host in [f.data["record"].split()[-1].rstrip(".")]
            if host == apex or host.endswith("." + apex)
        ]
        mx_ip_lists = await asyncio.gather(
            *(resolver.resolve(h, "A") for h in mx_hosts if h)
        )
        for host, ips in zip([h for h in mx_hosts if h], mx_ip_lists):
            for ip in ips:
                if not cdn.is_cdn(ip):
                    candidates.setdefault(ip, f"MX {host}")

        for ip, source in candidates.items():
            # A non-CDN IP matters most when the apex is CDN-fronted: it may be
            # the origin reachable directly, bypassing the WAF.
            severity = "medium" if fronted else "info"
            kind = "origin_candidate" if fronted else "host_ip"
            target.add(
                Finding(
                    module=self.name,
                    kind=kind,
                    value=ip,
                    data={"source": source, "fronted_by": target.meta.get("cdn", "")},
                    severity=severity,
                )
            )
