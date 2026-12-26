from types import SimpleNamespace

import pytest

from reconic.config import build_settings
from reconic.core.model import Target
from reconic.modules.inject import (
    InjectModule,
    crlf_hit,
    inject_url,
    lfi_hit,
    ssti_hit,
)


def test_oracles():
    assert ssti_hit("x recx49recx y")
    assert not ssti_hit("x recx{{7*7}}recx y")  # reflected but not evaluated
    assert lfi_hit("root:x:0:0:root:/root:/bin/bash")
    assert crlf_hit({"X-Reconic-CRLF": "hit", "Server": "nginx"})
    assert not crlf_hit({"Server": "nginx"})


def test_inject_url_replaces_first_param_or_adds_q():
    assert "id=PAY" in inject_url("https://x/a?id=1&p=2", "PAY")
    assert "q=PAY" in inject_url("https://x/a", "PAY")


class SstiFake:
    async def get(self, url, **kw):
        # a vulnerable template engine evaluates 7*7 and reflects recx49recx
        if "recx" in url and "7" in url:
            return SimpleNamespace(status=200, text="out: recx49recx", headers={})
        return SimpleNamespace(status=200, text="clean", headers={})


@pytest.mark.asyncio
async def test_ssti_detected_once():
    t = Target(domain="example.com")
    await InjectModule(build_settings("normal")).run(t, SstiFake())
    assert len(t.of_kind("template_injection")) == 1
    assert t.of_kind("template_injection")[0].severity == "high"


class CleanFake:
    async def get(self, url, **kw):
        return SimpleNamespace(status=200, text="<html>nothing reflected</html>", headers={})


@pytest.mark.asyncio
async def test_clean_app_no_findings():
    t = Target(domain="example.com")
    await InjectModule(build_settings("normal")).run(t, CleanFake())
    assert t.of_kind("template_injection") == []
    assert t.of_kind("lfi") == []
    assert t.of_kind("crlf_injection") == []
