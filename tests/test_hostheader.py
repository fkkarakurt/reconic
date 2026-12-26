from types import SimpleNamespace

import pytest

from reconic.config import build_settings
from reconic.core.model import Target
from reconic.modules.hostheader import HostHeaderModule, reflected_in

MARK = "reconic-hhi.example"


def test_reflected_in():
    assert reflected_in(MARK, f"https://{MARK}/reset", "") == "Location redirect"
    assert reflected_in(MARK, "", f'<a href="https://{MARK}/x">') == "absolute URL in body"
    assert reflected_in(MARK, "/local/path", "no marker here") is None
    # bare word, not a URL -> not flagged
    assert reflected_in(MARK, "", f"error: unknown host {MARK}") is None


class LocationPoisonFake:
    async def get(self, url, headers=None, **kw):
        host = (headers or {}).get("Host") or (headers or {}).get("X-Forwarded-Host", "")
        loc = f"https://{host}/login" if host else "/login"
        return SimpleNamespace(status=302, headers={"location": loc}, text="")


@pytest.mark.asyncio
async def test_detects_location_poisoning_high():
    t = Target(domain="x", scheme="https")
    await HostHeaderModule(build_settings("normal")).run(t, LocationPoisonFake())
    f = t.of_kind("host_header_injection")
    assert len(f) == 1 and f[0].severity == "high"


class CleanFake:
    async def get(self, url, headers=None, **kw):
        return SimpleNamespace(status=200, headers={"location": "/dashboard"},
                               text="<html>welcome</html>")


@pytest.mark.asyncio
async def test_clean_host_handling_not_flagged():
    t = Target(domain="x", scheme="https")
    await HostHeaderModule(build_settings("normal")).run(t, CleanFake())
    assert t.of_kind("host_header_injection") == []
