"""Host-header injection — a one-request check for a common, high-value bug.

Many frameworks build absolute URLs (password-reset links, redirects, canonical
tags) from the incoming Host header. If the server trusts an attacker-supplied
Host, those links point at the attacker's domain — the classic password-reset
poisoning primitive. This module sends the base request with a marker Host (and
the ``X-Forwarded-Host`` variant) and reports only when that exact marker comes
back in a redirect ``Location`` or an absolute URL in the body. One benign GET
per probe; nothing is changed.
"""

from __future__ import annotations

import re

from reconic.core.model import Finding, Target
from reconic.core.transport import Transport
from reconic.modules import register
from reconic.modules.base import Module

_MARKER = "reconic-hhi.example"


def reflected_in(marker: str, location: str, body: str) -> str | None:
    """Return where the marker host is reflected as a URL, or None."""
    loc = location or ""
    if marker in loc:
        return "Location redirect"
    # An absolute URL in the body that uses the attacker host (not just the bare
    # word appearing in, say, an error message).
    if re.search(r"https?://(?:[^/\s\"']*\.)?" + re.escape(marker), body or ""):
        return "absolute URL in body"
    return None


@register
class HostHeaderModule(Module):
    name = "hostheader"
    description = "Host-header injection (password-reset poisoning primitive)"
    order = 11
    needs_transport = True

    async def run(self, target: Target, transport: Transport | None) -> None:
        assert transport is not None

        for header in ("Host", "X-Forwarded-Host"):
            resp = await transport.get(
                target.base_url,
                headers={header: _MARKER},
                follow_redirects=False)
            if resp is None:
                continue
            location = resp.headers.get("location", "")
            where = reflected_in(_MARKER, location, getattr(resp, "text", "") or "")
            if where:
                sev = "high" if "Location" in where else "medium"
                target.add(Finding(
                    module=self.name, kind="host_header_injection",
                    value=target.base_url,
                    data={"header": header, "where": where,
                          "note": f"An attacker-controlled {header} is reflected "
                                  f"into a {where}; often poisons password-reset "
                                  "links and redirects."},
                    severity=sev))
                return  # one solid finding is enough
