"""Debug-mode and stack-trace disclosure.

A framework left in debug mode is the signature flaw of a rushed deployment: it
spills stack traces, source, environment and configuration, and in Werkzeug's
case an interactive console. These are high-signal and non-destructive to find —
a request to a path that does not exist, plus a benign malformed parameter, is
enough to make a misconfigured app hand over a debug page. This module inspects
those responses for known framework fingerprints; it never sends a payload meant
to execute.
"""

from __future__ import annotations

import asyncio
import uuid

from reconic.core.model import Finding, Target
from reconic.core.transport import Transport
from reconic.modules import register
from reconic.modules.base import Module

# (needle, label, severity). High = interactive debugger / full trace with env;
# the generic/whitelabel pages are weaker signals.
_SIGNATURES: list[tuple[str, str, str]] = [
    ("Werkzeug Debugger", "Werkzeug interactive debugger", "high"),
    ("werkzeug.debug", "Werkzeug interactive debugger", "high"),
    ("You're seeing this error because you have DEBUG = True", "Django DEBUG=True", "high"),
    ("Traceback (most recent call last)", "Python traceback", "high"),
    ("Whoops, looks like something went wrong", "Laravel/Symfony debug trace", "high"),
    ("Symfony\\Component", "Symfony stack trace", "high"),
    ("Action Controller: Exception caught", "Rails exception page", "high"),
    ("Server Error in '/' Application", "ASP.NET detailed error", "high"),
    ("[HttpException", "ASP.NET stack trace", "high"),
    ("at Object.<anonymous>", "Node.js stack trace", "high"),
    ("/node_modules/", "Node.js stack trace", "medium"),
    ("Whitelabel Error Page", "Spring Boot error page", "low"),
    ("<title>Application Error", "generic application error", "low"),
]


def detect_debug(text: str) -> tuple[str, str] | None:
    """Return (label, severity) for the strongest signature present, else None."""
    head = text[:16384]
    best: tuple[str, str] | None = None
    rank = {"high": 3, "medium": 2, "low": 1}
    for needle, label, severity in _SIGNATURES:
        if needle in head:
            if best is None or rank[severity] > rank[best[1]]:
                best = (label, severity)
    return best


@register
class DebugLeakModule(Module):
    name = "debugleak"
    description = "Detect debug mode and stack-trace information disclosure"
    order = 69
    needs_transport = True

    async def run(self, target: Target, transport: Transport | None) -> None:
        assert transport is not None
        base = target.base_url.rstrip("/")
        probes = [
            f"{base}/{uuid.uuid4().hex[:12]}",   # non-existent path -> 404 handler
            f"{base}/?reconic[]=1",              # benign malformed array param
        ]
        results = await asyncio.gather(
            *(transport.get(u, follow_redirects=False) for u in probes)
        )
        reported: set[str] = set()
        for url, resp in zip(probes, results):
            if resp is None:
                continue
            hit = detect_debug(getattr(resp, "text", "") or "")
            if not hit:
                continue
            label, severity = hit
            if label in reported:
                continue
            reported.add(label)
            target.add(Finding(
                module=self.name, kind="debug_disclosure", value=url,
                data={"framework": label, "status": resp.status,
                      "note": f"{label} exposed — leaks internal detail, "
                              "possibly source, config or environment."},
                severity=severity,
            ))
