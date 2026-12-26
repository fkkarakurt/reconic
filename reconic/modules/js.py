"""JavaScript analysis — endpoint and secret extraction.

Client-side JavaScript is where modern web apps leak their attack surface: hidden
API routes, internal hostnames, and far too often, live credentials. This module
collects every script referenced by the target (and the inline ones), pulls them
through the stealth transport, and mines them for two things:

* **Endpoints** — URL paths and absolute URLs that reveal API surface to test.
* **Secrets** — high-confidence credential patterns (cloud keys, tokens, JWTs).

Secret matches are reported at raised severity because a confirmed key in public
JavaScript is frequently a valid, rewardable finding on its own.
"""

from __future__ import annotations

import asyncio
import re
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from reconic.core.model import Finding, Target
from reconic.core.transport import Transport
from reconic.modules import register
from reconic.modules.base import Module

# High-confidence secret patterns. Kept deliberately specific to limit false
# positives — a noisy secret scanner is worse than none.
_SECRET_PATTERNS: list[tuple[str, str, str]] = [
    ("aws_access_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "critical"),
    ("google_api_key", r"\bAIza[0-9A-Za-z\-_]{35}\b", "high"),
    ("slack_token", r"\bxox[baprs]-[0-9A-Za-z-]{10,48}\b", "critical"),
    ("slack_webhook", r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+", "high"),
    ("github_token", r"\bgh[pousr]_[0-9A-Za-z]{36,}\b", "critical"),
    ("stripe_live_key", r"\bsk_live_[0-9A-Za-z]{24,}\b", "critical"),
    ("stripe_pub_key", r"\bpk_live_[0-9A-Za-z]{24,}\b", "medium"),
    ("sendgrid_key", r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b", "critical"),
    ("mailgun_key", r"\bkey-[0-9a-f]{32}\b", "high"),
    ("gitlab_pat", r"\bglpat-[0-9A-Za-z_-]{20}\b", "critical"),
    ("npm_token", r"\bnpm_[0-9A-Za-z]{36}\b", "critical"),
    ("shopify_token", r"\bshp(?:at|ca|ss)_[0-9a-f]{32}\b", "critical"),
    ("twilio_api_key", r"\bSK[0-9a-f]{32}\b", "high"),
    ("square_token", r"\b(?:sq0atp|EAAA)[0-9A-Za-z_-]{22,}\b", "high"),
    ("digitalocean_token", r"\bdop_v1_[a-f0-9]{64}\b", "critical"),
    ("figma_token", r"\bfigd_[A-Za-z0-9_-]{40,}\b", "high"),
    ("dropbox_token", r"\bsl\.[A-Za-z0-9_-]{100,}\b", "high"),
    ("newrelic_key", r"\bNRAK-[A-Z0-9]{27}\b", "high"),
    ("github_fine_pat", r"\bgithub_pat_[0-9A-Za-z_]{80,}\b", "critical"),
    ("google_oauth", r"\b[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com\b", "low"),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", "medium"),
    ("private_key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----", "critical"),
    ("generic_secret",
     r"(?i)(?:api[_-]?key|secret|token|passwd|password)[\"'\s:=]{1,4}"
     r"[\"']([0-9A-Za-z\-_]{16,64})[\"']", "medium"),
]

# Endpoints: absolute URLs and rooted/relative paths found in string literals.
_ENDPOINT_RE = re.compile(
    r"""["'`]("""
    r"""(?:https?:)?//[^"'`\s]{3,}"""                                  # //host/...
    r"""|/(?:[A-Za-z0-9_./?=&%\-]{2,})"""                              # /root-relative
    r"""|(?:api|rest|graphql|internal|service|services|v\d+)"""        # api/ rest/ ...
    r"""/[A-Za-z0-9_./?=&%\-]{2,}"""                                   # (relative, no slash)
    r""")["'`]"""
)
# Drop obvious static-asset noise so the endpoint list stays actionable.
_NOISE_SUFFIX = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".woff",
                 ".woff2", ".ttf", ".ico", ".map", ".webp")

_MAX_SCRIPTS = 60
_MAX_ENDPOINTS = 300


@register
class JsModule(Module):
    name = "js"
    description = "Extract endpoints and secrets from JavaScript"
    order = 60
    needs_transport = True

    async def run(self, target: Target, transport: Transport | None) -> None:
        assert transport is not None
        base = target.base_url

        page = await transport.get(base)
        if page is None:
            return

        script_urls, inline_blobs = self._collect_scripts(page.text, base)
        script_urls = script_urls[:_MAX_SCRIPTS]
        for url in script_urls:
            target.add(Finding(module=self.name, kind="js_file", value=url))

        bodies = await asyncio.gather(*(transport.get(u) for u in script_urls))
        corpus = list(inline_blobs)
        corpus.extend(r.text for r in bodies if r is not None)

        endpoints: set[str] = set()
        secrets_seen: set[tuple[str, str]] = set()
        for blob in corpus:
            endpoints.update(self._endpoints(blob))
            for kind, value, severity in self._secrets(blob):
                key = (kind, value)
                if key in secrets_seen:
                    continue
                secrets_seen.add(key)
                target.add(
                    Finding(
                        module=self.name,
                        kind="secret",
                        value=f"{kind}: {value}",
                        data={"type": kind, "secret": value},
                        severity=severity,
                    )
                )

        for ep in sorted(endpoints)[:_MAX_ENDPOINTS]:
            target.add(Finding(module=self.name, kind="js_endpoint", value=ep))

    def _collect_scripts(self, html: str, base: str) -> tuple[list[str], list[str]]:
        soup = BeautifulSoup(html, "html.parser")
        urls: list[str] = []
        inline: list[str] = []
        host = urlparse(base).netloc
        for tag in soup.find_all("script"):
            src = tag.get("src")
            if src:
                full = urljoin(base, src)
                # Keep same-origin and protocol-relative scripts; skip third-party.
                if urlparse(full).netloc in (host, ""):
                    urls.append(full)
            elif tag.string:
                inline.append(tag.string)
        # de-dup urls, preserve order
        seen: set[str] = set()
        uniq = [u for u in urls if not (u in seen or seen.add(u))]
        return uniq, inline

    @staticmethod
    def _endpoints(blob: str) -> set[str]:
        out: set[str] = set()
        for match in _ENDPOINT_RE.findall(blob):
            ep = match.strip()
            low = ep.lower()
            if low.endswith(_NOISE_SUFFIX):
                continue
            if len(ep) > 200:
                continue
            out.add(ep)
        return out

    @staticmethod
    def _secrets(blob: str) -> list[tuple[str, str, str]]:
        found: list[tuple[str, str, str]] = []
        for kind, pattern, severity in _SECRET_PATTERNS:
            for m in re.finditer(pattern, blob):
                # Use the captured group when the pattern has one, else the match.
                value = m.group(1) if m.groups() else m.group(0)
                found.append((kind, value[:80], severity))
        return found
