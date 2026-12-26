from types import SimpleNamespace

import pytest

from reconic.config import build_settings
from reconic.core.model import Target
from reconic.modules.takeover import TakeoverModule


class FakeTransport:
    def __init__(self, body: str):
        self.body = body

    async def get(self, url, **kwargs):
        return SimpleNamespace(status=404, text=self.body, headers={}, url=url)


class FakeResolver:
    def __init__(self, cname: str, target_resolves: bool = True):
        self.cname = cname
        self.target_resolves = target_resolves

    async def resolve(self, name, rdtype="A"):
        if rdtype == "CNAME":
            return [self.cname] if self.cname else []
        # A query: the CNAME target resolves unless we're modelling a dangling record
        return ["1.2.3.4"] if self.target_resolves else []


@pytest.mark.asyncio
async def test_detects_github_pages_takeover():
    mod = TakeoverModule(build_settings("normal"))
    target = Target(domain="example.com")
    transport = FakeTransport("There isn't a GitHub Pages site here.")
    resolver = FakeResolver("user.github.io")
    await mod._check(transport, resolver, target, "blog.example.com")
    hits = target.of_kind("subdomain_takeover")
    assert len(hits) == 1
    assert hits[0].data["service"] == "GitHub Pages"
    assert hits[0].severity == "high"


@pytest.mark.asyncio
async def test_no_takeover_when_cname_mismatch():
    mod = TakeoverModule(build_settings("normal"))
    target = Target(domain="example.com")
    # body matches a fingerprint, but CNAME points elsewhere -> no false positive
    transport = FakeTransport("There isn't a GitHub Pages site here.")
    resolver = FakeResolver("prod.internal.example.com")
    await mod._check(transport, resolver, target, "blog.example.com")
    assert target.of_kind("subdomain_takeover") == []


@pytest.mark.asyncio
async def test_no_takeover_on_healthy_page():
    mod = TakeoverModule(build_settings("normal"))
    target = Target(domain="example.com")
    transport = FakeTransport("<html><body>Welcome to my blog</body></html>")
    resolver = FakeResolver("user.github.io")
    await mod._check(transport, resolver, target, "blog.example.com")
    assert target.of_kind("subdomain_takeover") == []


@pytest.mark.asyncio
async def test_dangling_cname_nxdomain_is_flagged():
    mod = TakeoverModule(build_settings("normal"))
    target = Target(domain="example.com")
    # CNAME points at an S3 bucket whose target no longer resolves
    transport = FakeTransport("")  # fetch body is irrelevant here
    resolver = FakeResolver("old-bucket.s3.amazonaws.com", target_resolves=False)
    await mod._check(transport, resolver, target, "assets.example.com")
    hits = target.of_kind("subdomain_takeover")
    assert len(hits) == 1
    assert hits[0].severity == "high"
    assert "s3.amazonaws.com" in hits[0].data["service"]


@pytest.mark.asyncio
async def test_resolving_cname_to_known_provider_is_not_dangling():
    mod = TakeoverModule(build_settings("normal"))
    target = Target(domain="example.com")
    # CNAME target resolves and body is healthy -> no finding
    transport = FakeTransport("<html>live site</html>")
    resolver = FakeResolver("app.herokuapp.com", target_resolves=True)
    await mod._check(transport, resolver, target, "app.example.com")
    assert target.of_kind("subdomain_takeover") == []
