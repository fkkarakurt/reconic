"""Injection signals with deterministic oracles.

Extends the non-destructive signal set with three classes that can be confirmed
by a single unambiguous marker in the response, keeping false positives near
zero:

* **Template injection (SSTI)** — a reflected ``{{7*7}}`` / ``${7*7}`` that comes
  back as ``49`` proves server-side evaluation.
* **Local file read (LFI / path traversal)** — a ``root:x:0:0:`` line in the body
  means ``/etc/passwd`` was served.
* **CRLF / response splitting** — an injected header that reappears in the
  response headers means the newline was honoured.

Each test is one benign request; ``7*7`` and reading ``/etc/passwd`` change no
state. Candidate URLs come from the parameterised endpoints already discovered,
so the module tests the app's real surface rather than guessing.
"""

from __future__ import annotations

import asyncio
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from reconic.core.model import Finding, Target
from reconic.core.transport import Transport
from reconic.modules import register
from reconic.modules.base import Module

_CANARY = "recx"
_SSTI_PAYLOADS = [f"{_CANARY}{{{{7*7}}}}{_CANARY}", f"{_CANARY}$" + "{7*7}" + _CANARY]
_SSTI_ORACLE = f"{_CANARY}49{_CANARY}"
_LFI_PAYLOADS = ["/etc/passwd", "....//....//....//....//etc/passwd"]
_LFI_ORACLE = "root:x:0:0:"
_CRLF_HEADER = "x-reconic-crlf"
_CRLF_PAYLOAD = f"a%0d%0a{_CRLF_HEADER}%3a%20hit"
_MAX_URLS = 15


def ssti_hit(text: str) -> bool:
    return _SSTI_ORACLE in text


def lfi_hit(text: str) -> bool:
    return _LFI_ORACLE in text


def crlf_hit(headers: dict) -> bool:
    return any(k.lower() == _CRLF_HEADER for k in headers)


def inject_url(url: str, payload: str, *, raw: bool = False) -> str:
    """Place ``payload`` in the first query parameter (or add ``q``)."""
    parts = urlparse(url)
    params = parse_qsl(parts.query, keep_blank_values=True)
    if params:
        params = [(params[0][0], payload)] + params[1:]
    else:
        params = [("q", payload)]
    query = (
        "&".join(f"{k}={payload}" for k, _ in params[:1])  # keep raw encoding
        if raw else urlencode(params)
    )
    return urlunparse(parts._replace(query=query))


@register
class InjectModule(Module):
    name = "inject"
    description = "Confirmable injection signals: SSTI, LFI, CRLF"
    order = 72
    needs_transport = True

    async def run(self, target: Target, transport: Transport | None) -> None:
        assert transport is not None
        host = urlparse(target.base_url).netloc
        urls = [target.base_url]
        for f in target.of_kind("js_endpoint"):
            v = f.value
            if "?" in v and (v.startswith("http") and host in v):
                urls.append(v)
        urls = list(dict.fromkeys(urls))[:_MAX_URLS]

        found: set[str] = set()
        for url in urls:
            await asyncio.gather(
                self._ssti(transport, target, url, found),
                self._lfi(transport, target, url, found),
                self._crlf(transport, target, url, found),
            )

    async def _ssti(self, transport, target, url, found):
        if "ssti" in found:
            return
        for payload in _SSTI_PAYLOADS:
            resp = await transport.get(inject_url(url, payload))
            if resp and ssti_hit(getattr(resp, "text", "") or ""):
                found.add("ssti")
                target.add(Finding(
                    module=self.name, kind="template_injection", value=url,
                    data={"note": "Server-side template injection: {{7*7}} "
                                  "evaluated to 49.", "payload": payload},
                    severity="high"))
                return

    async def _lfi(self, transport, target, url, found):
        if "lfi" in found:
            return
        for payload in _LFI_PAYLOADS:
            resp = await transport.get(inject_url(url, payload))
            if resp and lfi_hit(getattr(resp, "text", "") or ""):
                found.add("lfi")
                target.add(Finding(
                    module=self.name, kind="lfi", value=url,
                    data={"note": "Local file read: /etc/passwd contents returned.",
                          "payload": payload},
                    severity="high"))
                return

    async def _crlf(self, transport, target, url, found):
        if "crlf" in found:
            return
        resp = await transport.get(inject_url(url, _CRLF_PAYLOAD, raw=True),
                                   follow_redirects=False)
        if resp and crlf_hit(getattr(resp, "headers", {}) or {}):
            found.add("crlf")
            target.add(Finding(
                module=self.name, kind="crlf_injection", value=url,
                data={"note": "CRLF injection: an injected header was reflected "
                              "into the response.", "payload": _CRLF_PAYLOAD},
                severity="high"))
