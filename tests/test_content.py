"""Deterministic tests for content-discovery logic (no network)."""

from types import SimpleNamespace

import pytest

from reconic.config import build_settings
from reconic.modules.content import ContentModule


class FakeTransport:
    """Returns a canned response per URL suffix; unknown URLs look like 404."""

    def __init__(self, routes: dict[str, tuple[int, str, dict]]):
        self.routes = routes

    async def get(self, url, **kwargs):
        for suffix, (status, text, headers) in self.routes.items():
            if url.endswith(suffix):
                return SimpleNamespace(status=status, text=text, headers=headers, url=url)
        return SimpleNamespace(status=404, text="not found", headers={}, url=url)


def _module():
    return ContentModule(build_settings("normal"))


@pytest.mark.asyncio
async def test_soft_404_similar_size_is_filtered():
    mod = _module()
    transport = FakeTransport({"/login": (200, "x" * 1010, {})})
    # baseline is a 200 catch-all of ~1000 bytes
    result = await mod._probe(transport, "http://t", "login", baseline=(200, 1000))
    assert result is None  # within 15% of baseline -> noise


@pytest.mark.asyncio
async def test_real_hit_with_different_size_is_reported():
    mod = _module()
    transport = FakeTransport({"/login": (200, "y" * 5000, {})})
    result = await mod._probe(transport, "http://t", "login", baseline=(200, 1000))
    assert result is not None
    assert result.data["status"] == 200


@pytest.mark.asyncio
async def test_404_is_dropped():
    mod = _module()
    transport = FakeTransport({})  # everything 404
    result = await mod._probe(transport, "http://t", "nothing", baseline=(404, 0))
    assert result is None


@pytest.mark.asyncio
async def test_sensitive_file_gets_raised_severity():
    mod = _module()
    transport = FakeTransport({"/.env": (200, "SECRET=1\n", {})})
    result = await mod._probe(transport, "http://t", ".env", baseline=(404, 0))
    assert result is not None
    assert result.severity == "critical"


@pytest.mark.asyncio
async def test_redirect_location_recorded():
    mod = _module()
    transport = FakeTransport({"/admin": (301, "", {"location": "/admin/"})})
    result = await mod._probe(transport, "http://t", "admin", baseline=(404, 0))
    assert result is not None
    assert result.data["location"] == "/admin/"


def test_candidates_include_extensions_and_sensitive():
    mod = ContentModule(build_settings("normal"))
    mod.settings.extensions = ["php", "bak"]
    cands = mod._candidates(["admin"])
    assert "admin" in cands
    assert "admin.php" in cands
    assert "admin.bak" in cands
    assert ".env" in cands  # sensitive paths always probed
