from types import SimpleNamespace

import pytest

from reconic.config import build_settings
from reconic.core.model import Target
from reconic.modules.vulns import (
    VulnsModule,
    reflected_chars,
    xss_marker,
    xss_verdict,
)


def test_xss_verdict_high_when_angle_brackets_survive():
    canary = "recxDEAD"
    body = f"x {xss_marker(canary)} y"  # everything raw
    assert reflected_chars(body, canary) == {"<", ">", "'", '"'}
    sev, _ = xss_verdict(reflected_chars(body, canary))
    assert sev == "high"


def test_xss_verdict_medium_when_only_quote_survives():
    # simulate a server that encodes < > but not the single quote
    canary = "recxBEEF"
    body = f"var s='{canary}SQ'"  # only the SQ'/quote token survives
    assert xss_verdict(reflected_chars(body, canary)) == (
        "medium", "breakout characters reflected unencoded: '")


def test_xss_verdict_none_when_all_encoded():
    canary = "recxFEED"
    body = f"{canary}LT&lt;{canary}GT&gt;"  # angle brackets HTML-encoded
    assert reflected_chars(body, canary) == set()
    assert xss_verdict(set()) is None


def _resp(status=200, headers=None, text=""):
    return SimpleNamespace(status=status, headers=headers or {}, text=text, url="u")


def _mod():
    return VulnsModule(build_settings("normal"))


class CorsFake:
    def __init__(self, reflect=True, credentials=False, wildcard=False):
        self.reflect, self.credentials, self.wildcard = reflect, credentials, wildcard

    async def get(self, url, headers=None, **kw):
        acao = ""
        if self.wildcard:
            acao = "*"
        elif self.reflect and headers:
            acao = headers.get("Origin", "")
        h = {"access-control-allow-origin": acao}
        if self.credentials:
            h["access-control-allow-credentials"] = "true"
        return _resp(headers=h)


@pytest.mark.asyncio
async def test_cors_reflected_origin_with_credentials_is_high():
    t = Target(domain="example.com")
    await _mod()._cors(CorsFake(reflect=True, credentials=True), t, "https://example.com")
    f = t.of_kind("cors_misconfig")
    assert f and f[0].severity == "high"


@pytest.mark.asyncio
async def test_cors_wildcard_is_low():
    t = Target(domain="example.com")
    await _mod()._cors(CorsFake(wildcard=True), t, "https://example.com")
    f = t.of_kind("cors_misconfig")
    assert f and f[0].severity == "low"


@pytest.mark.asyncio
async def test_cors_clean_is_not_flagged():
    t = Target(domain="example.com")
    await _mod()._cors(CorsFake(reflect=False), t, "https://example.com")
    assert t.of_kind("cors_misconfig") == []


class SelectiveCorsFake:
    """Reflects only origins matching a predicate (models a weak validator)."""

    def __init__(self, predicate, credentials=True):
        self.predicate, self.credentials = predicate, credentials

    async def get(self, url, headers=None, **kw):
        origin = (headers or {}).get("Origin", "")
        acao = origin if self.predicate(origin) else "https://example.com"
        h = {"access-control-allow-origin": acao}
        if self.credentials and acao == origin:
            h["access-control-allow-credentials"] = "true"
        return _resp(headers=h)


@pytest.mark.asyncio
async def test_cors_null_origin_reflected():
    t = Target(domain="example.com")
    await _mod()._cors(SelectiveCorsFake(lambda o: o == "null"), t,
                       "https://example.com")
    f = t.of_kind("cors_misconfig")
    assert f and f[0].severity == "high" and "null" in f[0].data["note"]


@pytest.mark.asyncio
async def test_cors_suffix_bypass_reflected():
    t = Target(domain="example.com")
    # validator naively accepts anything containing the domain
    await _mod()._cors(SelectiveCorsFake(lambda o: "example.com" in o), t,
                       "https://example.com")
    f = t.of_kind("cors_misconfig")
    assert f and f[0].severity == "high"


class RedirectFake:
    async def get(self, url, follow_redirects=True, **kw):
        return _resp(status=302, headers={"location": "https://reconic-canary.example/"})


@pytest.mark.asyncio
async def test_open_redirect_to_external_host_flagged():
    t = Target(domain="example.com")
    await _mod()._open_redirect(RedirectFake(), t, "https://example.com")
    assert len(t.of_kind("open_redirect")) == 1


class ReflectFake:
    async def get(self, url, **kw):
        # echo the query string back into the body unencoded
        marker = url.split("q=", 1)[1] if "q=" in url else ""
        return _resp(text=f"<html>search: {marker}</html>")


@pytest.mark.asyncio
async def test_reflected_metachars_raise_xss_signal():
    t = Target(domain="example.com")
    await _mod()._reflection(ReflectFake(), t, "https://example.com")
    assert len(t.of_kind("xss_signal")) == 1
    assert t.of_kind("reflection") == []
