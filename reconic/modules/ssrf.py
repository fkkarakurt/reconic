"""Server-side request forgery — one of the highest-value classes in bounty
programs, and detectable without ever attacking anything.

Two oracles, both non-destructive (a single benign GET per probe):

* **In-band**: steer a URL-like parameter at the cloud metadata service and look
  for metadata signatures reflected in the response. A server that fetches
  ``169.254.169.254`` and hands back its contents has a confirmed SSRF, and the
  signature match makes it a true positive, not a guess.
* **Out-of-band**: when the operator supplies a collaborator domain (``--oast``),
  each probe points a parameter at a unique ``<token>.<domain>`` host. The tool
  cannot see the operator's collaborator, so it records which token it planted
  where; a DNS/HTTP hit there confirms blind SSRF and the token says which
  parameter caused it.
"""

from __future__ import annotations

import secrets
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from reconic.core.model import Finding, Target
from reconic.core.surface import injectable_urls
from reconic.core.transport import Transport
from reconic.modules import register
from reconic.modules.base import Module

# Parameter names that commonly carry a URL the server will fetch.
_URL_PARAMS = frozenset({
    "url", "uri", "link", "src", "source", "dest", "destination", "redirect",
    "redirect_uri", "redir", "next", "continue", "return", "returnto",
    "return_url", "callback", "webhook", "image", "imageurl", "img", "fetch",
    "load", "feed", "host", "domain", "site", "page", "target", "to", "out",
    "view", "proxy", "remote", "path", "u", "q",
})

# AWS IMDSv1 is reachable with a bare GET and its listing is unmistakable.
_METADATA_URL = "http://169.254.169.254/latest/meta-data/"
# Signatures of the AWS metadata index — several together make a false match
# effectively impossible.
_METADATA_SIGNS = (
    "ami-id", "instance-id", "instance-type", "local-ipv4", "public-ipv4",
    "hostname", "iam/", "public-keys/", "reservation-id", "security-groups",
    "mac", "placement/",
)
_MAX_URLS = 20
_MIN_SIGNS = 3  # how many metadata markers must appear to confirm


def metadata_reflected(body: str) -> bool:
    """True when a response looks like the AWS metadata index was fetched."""
    if not body or len(body) > 20000:
        return False
    low = body.lower()
    return sum(1 for s in _METADATA_SIGNS if s in low) >= _MIN_SIGNS


def url_like_params(url: str) -> list[str]:
    names = [k for k, _ in parse_qsl(urlparse(url).query, keep_blank_values=True)]
    return [n for n in names if n.lower() in _URL_PARAMS]


def _set_param(url: str, name: str, value: str) -> str:
    parts = urlparse(url)
    params = parse_qsl(parts.query, keep_blank_values=True)
    params = [(k, value if k == name else v) for k, v in params]
    return urlunparse(parts._replace(query=urlencode(params, safe=":/?&=.")))


@register
class SsrfModule(Module):
    name = "ssrf"
    description = "Server-side request forgery (in-band metadata + out-of-band)"
    order = 73
    needs_transport = True

    async def run(self, target: Target, transport: Transport | None) -> None:
        assert transport is not None
        oast = self.settings.oast_domain

        candidates: list[tuple[str, str]] = []  # (url, param)
        for url in injectable_urls(target, limit=_MAX_URLS):
            for name in url_like_params(url):
                candidates.append((url, name))
        if not candidates:
            return

        probes = []  # OAST token map, reported once at the end

        for url, name in candidates:
            # --- in-band: cloud metadata reflection (self-confirming) ---
            resp = await transport.get(_set_param(url, name, _METADATA_URL))
            if resp is not None and metadata_reflected(getattr(resp, "text", "") or ""):
                target.add(Finding(
                    module=self.name, kind="ssrf", value=_set_param(url, name, _METADATA_URL),
                    data={"param": name, "evidence": "cloud metadata reflected",
                          "note": "Server fetched 169.254.169.254 and returned its "
                                  "contents — confirmed SSRF."},
                    severity="critical"))
                continue  # already proven for this param

            # --- out-of-band: plant a unique collaborator host ---
            if oast:
                token = f"r{secrets.token_hex(4)}"
                payload = f"http://{token}.{oast}/"
                await transport.get(_set_param(url, name, payload))
                probes.append((token, name, url))

        if probes:
            lines = "; ".join(f"{t}→{p}" for t, p, _ in probes)
            target.add(Finding(
                module=self.name, kind="ssrf_probe",
                value=f"{len(probes)} out-of-band probe(s) sent to *.{oast}",
                data={"note": "Check your collaborator for callbacks; each token "
                              "maps to the parameter that would cause one.",
                      "tokens": lines},
                severity="info"))
