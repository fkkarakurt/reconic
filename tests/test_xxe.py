from types import SimpleNamespace

import pytest

from reconic.config import build_settings
from reconic.core.model import Finding, Target
from reconic.modules.xxe import XxeModule, passwd_reflected, xml_affinity


def test_xml_affinity():
    assert xml_affinity("https://x/feed.xml")
    assert xml_affinity("https://x/services/soap")
    assert xml_affinity("https://x/ws/endpoint")
    assert not xml_affinity("https://x/api/users")


def test_passwd_reflected():
    assert passwd_reflected("... root:x:0:0:root:/root ...")
    assert not passwd_reflected("nothing here")
    assert not passwd_reflected("")


class XxeFake:
    """A SOAP endpoint vulnerable to XXE: reflects the resolved file."""

    async def request(self, method, url, content=None, headers=None, **kw):
        if "soap" in url and content and "file:///etc/passwd" in content:
            return SimpleNamespace(status=200, headers={},
                                   text="<r>root:x:0:0:root:/root:/bin/bash</r>")
        return SimpleNamespace(status=200, headers={}, text="<r></r>")


@pytest.mark.asyncio
async def test_detects_inband_xxe_on_xml_endpoint():
    t = Target(domain="x", scheme="https")
    t.add(Finding(module="js", kind="js_endpoint",
                  value="https://x/services/soap", data={}))
    await XxeModule(build_settings("normal")).run(t, XxeFake())
    hits = t.of_kind("xxe")
    assert len(hits) == 1 and hits[0].severity == "critical"


@pytest.mark.asyncio
async def test_ignores_non_xml_endpoints():
    t = Target(domain="x", scheme="https")
    t.add(Finding(module="js", kind="js_endpoint",
                  value="https://x/api/users", data={}))
    await XxeModule(build_settings("normal")).run(t, XxeFake())
    assert t.of_kind("xxe") == []


@pytest.mark.asyncio
async def test_blind_probe_with_oast():
    t = Target(domain="x", scheme="https")
    t.add(Finding(module="js", kind="js_endpoint",
                  value="https://x/feed.xml", data={}))
    s = build_settings("normal")
    s.oast_domain = "id.oast.live"
    sent = []

    class OastFake:
        async def request(self, method, url, content=None, headers=None, **kw):
            sent.append(content or "")
            return SimpleNamespace(status=200, headers={}, text="<r></r>")

    await XxeModule(s).run(t, OastFake())
    assert t.of_kind("xxe_probe")
    assert any("id.oast.live" in c for c in sent)
