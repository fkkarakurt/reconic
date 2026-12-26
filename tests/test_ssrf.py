from types import SimpleNamespace

import pytest

from reconic.config import build_settings
from reconic.core.model import Finding, Target
from reconic.modules.ssrf import (
    SsrfModule,
    metadata_reflected,
    url_like_params,
)

_META_BODY = "ami-id\ninstance-id\ninstance-type\nlocal-ipv4\niam/\nhostname\n"


def test_metadata_reflected():
    assert metadata_reflected(_META_BODY) is True
    assert metadata_reflected("ami-id only") is False       # one marker
    assert metadata_reflected("") is False
    assert metadata_reflected("normal page about instance-id of a product") is False


def test_url_like_params():
    assert url_like_params("http://x/a?url=1&foo=2") == ["url"]
    assert url_like_params("http://x/a?redirect=1&next=2") == ["redirect", "next"]
    assert url_like_params("http://x/a?name=bob") == []


class MetadataSsrfFake:
    """A server with SSRF on ?url=: fetching 169.254.169.254 returns metadata."""

    async def get(self, url, **kw):
        if "169.254.169.254" in url and "url=" in url:
            return SimpleNamespace(status=200, headers={}, text=_META_BODY)
        return SimpleNamespace(status=200, headers={}, text="normal page")


def _target_with_url_param():
    t = Target(domain="x", scheme="http")
    t.add(Finding(module="crawl", kind="endpoint", value="http://x/fetch?url=http://a.com",
                  data={"params": ["url"]}))
    return t


@pytest.mark.asyncio
async def test_detects_inband_metadata_ssrf():
    t = _target_with_url_param()
    await SsrfModule(build_settings("normal")).run(t, MetadataSsrfFake())
    hits = t.of_kind("ssrf")
    assert len(hits) == 1
    assert hits[0].severity == "critical"
    assert hits[0].data["param"] == "url"


class NoSsrfFake:
    async def get(self, url, **kw):
        return SimpleNamespace(status=200, headers={}, text="normal page")


@pytest.mark.asyncio
async def test_no_false_positive_without_reflection():
    t = _target_with_url_param()
    await SsrfModule(build_settings("normal")).run(t, NoSsrfFake())
    assert t.of_kind("ssrf") == []


@pytest.mark.asyncio
async def test_oast_probes_recorded():
    t = _target_with_url_param()
    s = build_settings("normal")
    s.oast_domain = "abc.oast.example"
    sent = []

    class OastFake:
        async def get(self, url, **kw):
            sent.append(url)
            return SimpleNamespace(status=200, headers={}, text="normal page")

    await SsrfModule(s).run(t, OastFake())
    probes = t.of_kind("ssrf_probe")
    assert len(probes) == 1
    assert "oast.example" in probes[0].value
    assert any("abc.oast.example" in u for u in sent)  # planted the collaborator host
