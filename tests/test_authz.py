from types import SimpleNamespace

import pytest

from reconic.config import build_settings
from reconic.core.model import Finding, Target
from reconic.modules.authz import (
    AuthzModule,
    is_authenticated,
    looks_privileged,
    missing_authz,
)


def test_is_authenticated():
    assert is_authenticated({"Cookie": "session=1"})
    assert is_authenticated({"Authorization": "Bearer x"})
    assert not is_authenticated({"X-Thing": "y"})


def test_looks_privileged():
    assert looks_privileged("https://x/admin/users")
    assert looks_privileged("https://x/api/me")
    assert not looks_privileged("https://x/about")


def test_missing_authz_logic():
    body = "private dashboard data for user alice " * 10
    assert missing_authz(200, body, 200, body) is True        # same content, no auth
    assert missing_authz(200, body, 401, "login") is False    # properly protected
    assert missing_authz(200, body, 302, "") is False         # redirect to login
    assert missing_authz(200, "tiny", 200, "tiny") is False   # too small to judge


def _authed_settings():
    s = build_settings("normal")
    s.extra_headers = {"Cookie": "session=abc"}
    return s


class AuthzFake:
    """/admin served identically with and without the session (broken),
    /account returns 401 without the session (properly protected)."""

    PRIVATE = "secret admin panel content " * 10

    async def get(self, url, authless=False, **kw):
        if "/admin" in url:
            return SimpleNamespace(status=200, headers={}, text=self.PRIVATE)
        if "/account" in url:
            if authless:
                return SimpleNamespace(status=401, headers={}, text="unauthorized")
            return SimpleNamespace(status=200, headers={}, text=self.PRIVATE)
        return SimpleNamespace(status=200, headers={}, text="public")


@pytest.mark.asyncio
async def test_detects_only_the_unprotected_privileged_endpoint():
    t = Target(domain="x", scheme="http")
    t.add(Finding(module="crawl", kind="endpoint", value="http://x/admin/users", data={}))
    t.add(Finding(module="crawl", kind="endpoint", value="http://x/account/profile", data={}))
    await AuthzModule(_authed_settings()).run(t, AuthzFake())
    hits = [f.value for f in t.of_kind("broken_access_control")]
    assert any("/admin" in h for h in hits)
    assert not any("/account" in h for h in hits)


@pytest.mark.asyncio
async def test_skips_when_not_authenticated():
    t = Target(domain="x", scheme="http")
    t.add(Finding(module="crawl", kind="endpoint", value="http://x/admin", data={}))
    await AuthzModule(build_settings("normal")).run(t, AuthzFake())
    assert t.of_kind("broken_access_control") == []
