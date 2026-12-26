import pytest

from reconic.config import build_settings
from reconic.core.model import Finding, Target
from reconic.modules.blindxss import BlindXssModule, payload_for


def test_payload_embeds_token_and_oast():
    p = payload_for("babc1234", "x.oast.net")
    assert "babc1234.x.oast.net" in p
    assert "<script" in p


class Recorder:
    def __init__(self):
        self.gets = []
        self.posts = []

    async def get(self, url, headers=None, **kw):
        self.gets.append((url, headers or {}))
        from types import SimpleNamespace
        return SimpleNamespace(status=200, headers={}, text="")

    async def request(self, method, url, data=None, **kw):
        if method == "POST":
            self.posts.append((url, data or {}))
        from types import SimpleNamespace
        return SimpleNamespace(status=200, headers={}, text="")


def _settings_with_oast():
    s = build_settings("normal")
    s.oast_domain = "id.oast.live"
    return s


@pytest.mark.asyncio
async def test_plants_header_param_and_form_vectors():
    t = Target(domain="x", scheme="http")
    t.add(Finding(module="crawl", kind="endpoint", value="http://x/search?q=1",
                  data={"params": ["q"], "method": "get"}))
    t.add(Finding(module="crawl", kind="endpoint", value="http://x/feedback",
                  data={"params": ["comment"], "method": "post", "source": "form"}))
    rec = Recorder()
    await BlindXssModule(_settings_with_oast()).run(t, rec)

    probe = t.of_kind("blindxss_probe")
    assert len(probe) == 1
    # header vectors + the one GET param + the one POST form were all planted
    assert any("id.oast.live" in (h.get("User-Agent", "")) for _, h in rec.gets)
    assert any("q=" in url and "oast.live" in url for url, _ in rec.gets)
    assert rec.posts and "oast.live" in str(rec.posts[0][1])


@pytest.mark.asyncio
async def test_noop_without_oast():
    t = Target(domain="x", scheme="http")
    await BlindXssModule(build_settings("normal")).run(t, Recorder())
    assert t.of_kind("blindxss_probe") == []
