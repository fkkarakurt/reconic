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
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from reconic.core.model import Finding, Target
from reconic.core.surface import injectable_urls
from reconic.core.transport import Transport
from reconic.modules import register
from reconic.modules.base import Module

# A clearly external marker host; a redirect/reflection to this is unambiguous.
_EVIL_HOST = "reconic-canary.example"
_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_REDIRECT_PARAMS = ["url", "next", "redirect", "redir", "return", "returnUrl",
                    "returnTo", "dest", "destination", "continue", "r", "u", "to"]
_MAX_HOSTS = 20

# Each metacharacter is tagged with its own canary so we can tell exactly which
# survived unencoded, regardless of surrounding context.
_XSS_PROBE = [("<", "LT"), (">", "GT"), ("'", "SQ"), ('"', "DQ")]


def xss_marker(canary: str) -> str:
    return "".join(f"{canary}{tag}{ch}" for ch, tag in _XSS_PROBE)


def reflected_chars(body: str, canary: str) -> set[str]:
    """Which of < > ' " came back raw (unencoded) next to the canary."""
    return {ch for ch, tag in _XSS_PROBE if f"{canary}{tag}{ch}" in body}


def xss_verdict(survivors: set[str]) -> tuple[str, str] | None:
    """Map surviving metacharacters to (severity, note), or None."""
    if {"<", ">"} <= survivors:
        return "high", "'<' and '>' reflected unencoded — HTML/script injection"
    if survivors & {"'", '"', "<"}:
        chars = " ".join(sorted(survivors))
        return "medium", f"breakout characters reflected unencoded: {chars}"
    return None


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

        # Parameter checks run against the real discovered surface, falling back
        # to the base URL's own canary parameter when nothing was crawled.
        surface = injectable_urls(target, limit=_MAX_HOSTS)
        for url in surface:
            await self._reflection_url(transport, target, url)
            await self._open_redirect_url(transport, target, url)
        await self._open_redirect(transport, target, target.base_url)
        await self._reflection(transport, target, target.base_url)

    async def _cors(self, transport: Transport, target: Target, url: str) -> None:
        # Each probe is an attacker-controllable Origin. If any is reflected into
        # Access-Control-Allow-Origin — especially with credentials — a malicious
        # page can read authenticated responses (account takeover).
        arbitrary = f"https://{_EVIL_HOST}"
        probes = [
            (arbitrary, "reflects an arbitrary Origin"),
            ("null", "reflects the 'null' Origin (exploitable from a sandboxed iframe)"),
            # Weak validation that only checks the domain is a substring/suffix.
            (f"https://{target.domain}.{_EVIL_HOST}",
             "reflects a look-alike Origin (broken suffix validation)"),
        ]
        best: tuple[int, str, str, str] | None = None
        for origin, desc in probes:
            resp = await transport.get(url, headers={"Origin": origin})
            if resp is None:
                continue
            acao = resp.headers.get("access-control-allow-origin", "")
            acac = resp.headers.get("access-control-allow-credentials", "").lower()
            if acao == origin:
                sev = "high" if acac == "true" else "medium"
                note = desc + (" with credentials" if acac == "true" else "")
            elif acao == "*" and best is None:
                sev, note, acac = "low", "wildcard Access-Control-Allow-Origin", acac
            else:
                continue
            rank = _SEV_RANK.get(sev, 0)
            if best is None or rank > best[0]:
                best = (rank, sev, note, f"{acao}|{acac or 'false'}")
        if best is None:
            return
        _, sev, note, meta = best
        acao, acac = meta.split("|", 1)
        target.add(Finding(module=self.name, kind="cors_misconfig", value=url,
                           data={"acao": acao, "credentials": acac, "note": note},
                           severity=sev))

    async def _reflection_url(self, transport: Transport, target: Target, url: str) -> None:
        """Inject metachar probes into each param of a discovered URL."""
        parts = urlparse(url)
        params = parse_qsl(parts.query, keep_blank_values=True)
        if not params:
            return
        # Test one parameter at a time so the finding names the exact sink.
        for idx, (name, _) in enumerate(params):
            canary = "recx" + secrets.token_hex(4)
            marker = xss_marker(canary)
            injected = urlencode([(k, marker if i == idx else v)
                                  for i, (k, v) in enumerate(params)])
            test = urlunparse(parts._replace(query=injected))
            resp = await transport.get(test)
            if resp is None or canary not in resp.text:
                continue
            verdict = xss_verdict(reflected_chars(resp.text, canary))
            if verdict:
                severity, note = verdict
                target.add(Finding(
                    module=self.name, kind="xss_signal", value=test,
                    data={"note": note, "parameter": name}, severity=severity))
                return

    async def _open_redirect_url(self, transport: Transport, target: Target, url: str) -> None:
        """Test a discovered URL's redirect-looking params for off-site redirect."""
        parts = urlparse(url)
        params = parse_qsl(parts.query, keep_blank_values=True)
        targets = [k for k, _ in params if k.lower() in _REDIRECT_PARAMS]
        for param in targets:
            injected = urlencode([(k, f"https://{_EVIL_HOST}/" if k == param else v)
                                  for k, v in params])
            test = urlunparse(parts._replace(query=injected))
            resp = await transport.get(test, follow_redirects=False)
            if resp is None or resp.status not in (301, 302, 303, 307, 308):
                continue
            if urlparse(resp.headers.get("location", "")).netloc == _EVIL_HOST:
                target.add(Finding(
                    module=self.name, kind="open_redirect", value=test,
                    data={"parameter": param,
                          "location": resp.headers.get("location", "")},
                    severity="medium"))
                return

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
        resp = await transport.get(f"{base}?q={xss_marker(canary)}")
        if resp is None or canary not in resp.text:
            return
        verdict = xss_verdict(reflected_chars(resp.text, canary))
        if verdict:
            severity, note = verdict
            target.add(Finding(
                module=self.name, kind="xss_signal", value=f"{base}?q=",
                data={"note": note}, severity=severity))
        else:
            target.add(Finding(
                module=self.name, kind="reflection", value=f"{base}?q=",
                data={"note": "input reflected (encoded); review for context"},
                severity="low"))
