"""Parameter mining — find hidden query parameters on known paths.

Many endpoints accept a parameter that is never linked: an API route whose
``path`` or ``q`` drives the real behaviour, built dynamically in JavaScript and
so invisible to a crawler. This module takes the paths already discovered and
probes each with a curated list of high-value parameter names, keeping only the
ones the server actually reacts to — the canary value is reflected, or the
response's status changes. Those become parameterised endpoints the vulns, sqli
and inject modules then test, which is how a hidden ``/api/file?path=`` or
``…/search?q=`` gets exercised at all.
"""

from __future__ import annotations

import asyncio
import secrets
from urllib.parse import urljoin, urlparse, urlunparse

from reconic.core.model import Finding, Target
from reconic.core.transport import Transport
from reconic.modules import register
from reconic.modules.base import Module

# High-value parameter names across injection, file and logic bugs.
_PARAM_WORDS = [
    "id", "q", "query", "search", "s", "term", "keyword", "name", "path", "file",
    "filename", "filepath", "url", "uri", "u", "redirect", "dest", "page", "p",
    "category", "cat", "type", "action", "cmd", "exec", "include", "template",
    "lang", "dir", "download", "doc", "document", "view", "data", "format",
    "sort", "filter", "key", "token", "callback", "user", "username", "email",
    "product", "productId", "item", "ref", "src", "load", "fetch", "next",
]
_MAX_PATHS = 20
_MAX_FOUND_PER_PATH = 6
# Paths likely to take a meaningful parameter are mined first.
_PRIORITY = ("api", "rest", "graphql", "file", "search", "query", "download",
             "view", "load", "fetch", "render", "proxy", "redirect", "include")


def param_is_live(base_status: int, base_len: int, canary: str,
                  resp_status: int, resp_body: str) -> bool:
    """A parameter counts as real if the server reflects it or reacts to it."""
    if canary in resp_body:
        return True
    if resp_status != base_status and resp_status not in (429,):
        return True
    return False


@register
class ParamMinerModule(Module):
    name = "paramminer"
    description = "Discover hidden query parameters on known paths"
    order = 64
    needs_transport = True

    async def run(self, target: Target, transport: Transport | None) -> None:
        assert transport is not None
        host = urlparse(target.base_url).netloc

        # Candidate paths: discovered paths that do not already carry a query.
        paths: list[str] = []
        seen: set[str] = set()

        def consider(url: str):
            if not url.startswith("http"):
                url = urljoin(target.base_url, url)
            parts = urlparse(url)
            if parts.netloc != host or parts.query:
                return
            clean = urlunparse(parts._replace(query="", fragment=""))
            if clean not in seen:
                seen.add(clean)
                paths.append(clean)

        consider(target.base_url)
        for f in target.of_kind("js_endpoint"):
            if not f.value.startswith("//"):
                consider(f.value)
        for f in target.of_kind("endpoint"):
            consider(f.value)
        # Mine the likeliest paths first, then cap.
        paths.sort(key=lambda u: 0 if any(h in u.lower() for h in _PRIORITY) else 1)
        paths = paths[:_MAX_PATHS]

        for path in paths:
            await self._mine(transport, target, path)

    async def _mine(self, transport: Transport, target: Target, path: str) -> None:
        base = await transport.get(path, follow_redirects=False)
        if base is None:
            return
        base_status = base.status
        base_len = len(getattr(base, "text", "") or "")

        async def probe(word: str):
            canary = "recx" + secrets.token_hex(3)
            sep = "&" if urlparse(path).query else "?"
            resp = await transport.get(f"{path}{sep}{word}={canary}",
                                       follow_redirects=False)
            if resp is None:
                return None
            if param_is_live(base_status, base_len, canary,
                             resp.status, getattr(resp, "text", "") or ""):
                return word
            return None

        results = await asyncio.gather(*(probe(w) for w in _PARAM_WORDS))
        found = [w for w in results if w][:_MAX_FOUND_PER_PATH]
        if not found:
            return
        sep = "?"
        url = f"{path}{sep}" + "&".join(f"{w}=1" for w in found)
        target.add(Finding(
            module=self.name, kind="endpoint", value=url,
            data={"params": found, "method": "get", "source": "paramminer"},
            severity="info"))
        for w in found:
            target.add(Finding(module=self.name, kind="parameter", value=w,
                               data={"path": path}, severity="info"))
