"""HTTP header reconnaissance and security-header analysis.

Fetches the target's base URL through the shared stealth transport and records
both the raw response headers and an assessment of missing security headers.
It doubles as the first touch of the target, so WAF/CDN attribution detected
here informs the pacing of every module that follows.
"""

from __future__ import annotations

from reconic.core.model import Finding, Target
from reconic.core.transport import Transport
from reconic.modules import register
from reconic.modules.base import Module

# Header -> severity when absent. These are the headers whose absence is worth
# flagging on a modern web property.
_SECURITY_HEADERS = {
    "strict-transport-security": "medium",
    "content-security-policy": "medium",
    "x-frame-options": "low",
    "x-content-type-options": "low",
    "referrer-policy": "low",
    "permissions-policy": "low",
}


@register
class HeadersModule(Module):
    name = "headers"
    description = "Fetch HTTP headers and flag missing security headers"
    order = 10
    needs_transport = True

    async def run(self, target: Target, transport: Transport | None) -> None:
        assert transport is not None
        resp = await transport.get(target.base_url)
        if resp is None:
            return

        for name, value in resp.headers.items():
            target.add(
                Finding(
                    module=self.name,
                    kind="http_header",
                    value=name,
                    data={"value": value},
                )
            )

        present = {k.lower() for k in resp.headers}
        for header, severity in _SECURITY_HEADERS.items():
            if header not in present:
                target.add(
                    Finding(
                        module=self.name,
                        kind="missing_security_header",
                        value=header,
                        severity=severity,
                    )
                )

        if resp.waf.detected:
            target.add(
                Finding(
                    module=self.name,
                    kind="waf",
                    value=resp.waf.vendor or "unknown",
                    data={"reason": resp.waf.reason},
                    severity="info",
                )
            )
