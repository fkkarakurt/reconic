"""DNS record enumeration for the apex domain.

Resolves the common record types in parallel and records each value. MX, NS and
TXT in particular feed later correlation — mail providers, delegated zones and
SPF/DMARC policy all narrow down the real infrastructure behind a target.
"""

from __future__ import annotations

import asyncio

from reconic.core.model import Finding, Target
from reconic.core.resolver import Resolver
from reconic.core.transport import Transport
from reconic.modules import register
from reconic.modules.base import Module

_RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA"]


@register
class DnsModule(Module):
    name = "dns"
    description = "Resolve apex DNS records (A/AAAA/MX/NS/TXT/SOA/CNAME)"
    order = 15
    needs_transport = False

    async def run(self, target: Target, transport: Transport | None) -> None:
        resolver = Resolver(timeout=min(5.0, self.settings.timeout),
                            doh=self.settings.doh, proxy=self.settings.egress_proxy())
        results = await asyncio.gather(
            *(resolver.resolve(target.domain, rt) for rt in _RECORD_TYPES)
        )
        for rtype, values in zip(_RECORD_TYPES, results):
            for value in values:
                target.add(
                    Finding(
                        module=self.name,
                        kind="dns_record",
                        value=f"{rtype} {value}",
                        data={"type": rtype, "record": value},
                    )
                )
