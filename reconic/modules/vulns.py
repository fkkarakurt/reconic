"""Active, non-destructive vulnerability signals.

These are the checks that most often convert recon into a paid report, kept
strictly to *signals*: a single benign request each, no payload that changes
server state, no exploitation. Each positive result is something a human should
confirm and submit:

* **CORS misconfiguration** — does the app reflect an arbitrary ``Origin`` (and,
  worse, with credentials allowed)?
* **Open redirect** — does a redirect parameter send the browser to an
  attacker-controlled host?
* **Reflected input (XSS signal)** — is an injected marker, including HTML
  metacharacters, reflected unencoded in the response?

Findings are deliberately conservative to keep false positives low.
"""

from __future__ import annotations

import secrets
from urllib.parse import urlparse

from reconic.core.model import Finding, Target
from reconic.core.transport import Transport
from reconic.modules import register
from reconic.modules.base import Module

# A clearly external marker host; a redirect/reflection to this is unambiguous.
_EVIL_HOST = "reconic-canary.example"
_REDIRECT_PARAMS = ["url", "next", "redirect", "redir", "return", "returnUrl",
                    "returnTo", "dest", "destination", "continue", "r", "u", "to"]
_MAX_HOSTS = 20


@register
class VulnsModule(Module):
    name = "vulns"
    description = "Non-destructive checks: CORS, open redirect, reflected XSS signal"
    order = 70
    needs_transport = True

    async def run(self, target: Target, transport: Transport | None) -> None:
        assert transport is not None
        hosts = [target.base_url]
        hosts += [f.value for f in target.of_kind("live_host")][:_MAX_HOSTS]
        seen = set()
        for url in hosts:
            if url in seen:
                continue
            seen.add(url)
            await self._cors(transport, target, url)
        # Parameter-based checks are noisier, so run them on the base URL only.
        await self._open_redirect(transport, target, target.base_url)
        await self._reflection(transport, target, target.base_url)

    async def _cors(self, transport: Transport, target: Target, url: str) -> None:
        origin = f"https://{_EVIL_HOST}"
        resp = await transport.get(url, headers={"Origin": origin})
        if resp is None:
            return
        acao = resp.headers.get("access-control-allow-origin", "")
        acac = resp.headers.get("access-control-allow-credentials", "").lower()
        if acao == origin:
            sev = "high" if acac == "true" else "medium"
            note = "reflects arbitrary Origin" + (" with credentials" if acac == "true" else "")
        elif acao == "*":
            sev = "low"
            note = "wildcard Access-Control-Allow-Origin"
        else:
            return
        target.add(Finding(module=self.name, kind="cors_misconfig", value=url,
                           data={"acao": acao, "credentials": acac or "false", "note": note},
                           severity=sev))

    async def _open_redirect(self, transport: Transport, target: Target, base: str) -> None:
        for param in _REDIRECT_PARAMS:
            test = f"{base}?{param}=https://{_EVIL_HOST}/"
            resp = await transport.get(test, follow_redirects=False)
            if resp is None or resp.status not in (301, 302, 303, 307, 308):
                continue
            location = resp.headers.get("location", "")
            if urlparse(location).netloc == _EVIL_HOST:
                target.add(Finding(
                    module=self.name, kind="open_redirect", value=test,
                    data={"parameter": param, "location": location}, severity="medium",
                ))
                return  # one confirmed redirect parameter is enough

    async def _reflection(self, transport: Transport, target: Target, base: str) -> None:
        canary = "recx" + secrets.token_hex(4)
        marker = f'{canary}"><'
        resp = await transport.get(f"{base}?q={marker}")
        if resp is None:
            return
        body = resp.text
        if marker in body:
            # HTML metacharacters survived unencoded -> strong XSS signal.
            target.add(Finding(
                module=self.name, kind="xss_signal", value=f"{base}?q=",
                data={"note": "injected marker with < > \" reflected unencoded"},
                severity="medium",
            ))
        elif canary in body:
            target.add(Finding(
                module=self.name, kind="reflection", value=f"{base}?q=",
                data={"note": "input reflected (encoded); review for context"},
                severity="low",
            ))
