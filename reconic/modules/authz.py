"""Access-control testing — only runs on an authenticated scan.

Given a session (``--cookie`` / ``--bearer``), the most valuable thing to check
is whether the server actually enforces it. This module replays discovered,
privileged-looking endpoints twice — once with the session and once with it
stripped — and flags any that still return the same substantial content without
authentication. A proper endpoint answers the credential-less request with 401,
403 or a login redirect; one that serves the data anyway is a missing
access-control finding to verify. It only reads; it never changes state.
"""

from __future__ import annotations

import asyncio
import difflib
from urllib.parse import urljoin, urlparse, urlunparse

from reconic.core.model import Finding, Target
from reconic.core.transport import Transport
from reconic.modules import register
from reconic.modules.base import Module

# Path fragments that suggest an endpoint should require a session.
_PRIVILEGED = (
    "admin", "account", "profile", "/me", "/user", "/users", "dashboard",
    "settings", "private", "internal", "manage", "order", "orders", "billing",
    "invoice", "payment", "wallet", "api/me", "myaccount", "secure", "config",
)
_MAX_ENDPOINTS = 15


def is_authenticated(extra_headers: dict) -> bool:
    return any(k.lower() in ("cookie", "authorization") for k in extra_headers)


def looks_privileged(url: str) -> bool:
    low = urlparse(url).path.lower()
    return any(frag in low for frag in _PRIVILEGED)


def missing_authz(authed_status: int, authed_body: str,
                  unauth_status: int, unauth_body: str) -> bool:
    """True when the credential-less request still returns the private content."""
    if authed_status != 200 or unauth_status != 200:
        return False
    if len(authed_body) < 100:
        return False
    # The unauthenticated response must essentially match the authenticated one.
    return difflib.SequenceMatcher(None, authed_body, unauth_body).quick_ratio() >= 0.90


@register
class AuthzModule(Module):
    name = "authz"
    description = "Missing access-control checks (authenticated scans only)"
    order = 74
    needs_transport = True

    async def run(self, target: Target, transport: Transport | None) -> None:
        assert transport is not None
        if not is_authenticated(self.settings.extra_headers):
            return  # nothing to compare against without a session

        host = urlparse(target.base_url).netloc
        urls: list[str] = []
        seen: set[str] = set()

        def consider(url: str):
            if not url.startswith("http"):
                url = urljoin(target.base_url, url)
            parts = urlparse(url)
            if parts.netloc != host or not looks_privileged(url):
                return
            clean = urlunparse(parts._replace(fragment=""))
            if clean not in seen:
                seen.add(clean)
                urls.append(clean)

        for kind in ("endpoint", "js_endpoint", "live_host", "path"):
            for f in target.of_kind(kind):
                if not f.value.startswith("//"):
                    consider(f.value)
        urls = urls[:_MAX_ENDPOINTS]

        async def check(url: str):
            authed = await transport.get(url, follow_redirects=False)
            unauth = await transport.get(url, follow_redirects=False, authless=True)
            if authed is None or unauth is None:
                return None
            if missing_authz(authed.status, getattr(authed, "text", "") or "",
                             unauth.status, getattr(unauth, "text", "") or ""):
                return url
            return None

        for res in await asyncio.gather(*(check(u) for u in urls)):
            if res:
                target.add(Finding(
                    module=self.name, kind="broken_access_control", value=res,
                    data={"note": "A privileged-looking endpoint returns the same "
                                  "content without a session — verify access control."},
                    severity="high"))
