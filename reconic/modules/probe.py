"""Live-host probing.

Takes the hosts discovered so far (the apex plus every resolved subdomain) and
probes each over the shared stealth transport to learn which are actually
serving HTTP, on which scheme, with what status, title and server banner. This
is the bridge between "a name resolves" and "a name is a live attack surface",
and because it runs after discovery it turns a flat subdomain list into a ranked
set of reachable endpoints.
"""

from __future__ import annotations

import asyncio
import re

from reconic.core.model import Finding, Target
from reconic.core.transport import Transport
from reconic.modules import register
from reconic.modules.base import Module

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


@register
class ProbeModule(Module):
    name = "probe"
    description = "Probe discovered hosts for live HTTP services"
    order = 40
    needs_transport = True

    async def run(self, target: Target, transport: Transport | None) -> None:
        assert transport is not None
        hosts = {target.domain}
        hosts.update(f.value for f in target.of_kind("subdomain"))

        results = await asyncio.gather(*(self._probe(transport, h) for h in hosts))
        for finding in results:
            if finding is not None:
                target.add(finding)

    async def _probe(self, transport: Transport, host: str) -> Finding | None:
        # Prefer the configured scheme, then fall back to the other.
        order = (["https", "http"] if self.settings.scheme == "https"
                 else ["http", "https"])
        for scheme in order:
            resp = await transport.get(f"{scheme}://{host}")
            if resp is None:
                continue
            title_match = _TITLE_RE.search(resp.text)
            title = title_match.group(1).strip()[:120] if title_match else ""
            data = {
                "scheme": scheme,
                "status": resp.status,
                "server": resp.headers.get("server", ""),
                "title": re.sub(r"\s+", " ", title),
            }
            if resp.waf.detected:
                data["waf"] = resp.waf.vendor or "unknown"
            return Finding(
                module=self.name,
                kind="live_host",
                value=f"{scheme}://{host}",
                data={k: v for k, v in data.items() if v != ""},
            )
        return None
