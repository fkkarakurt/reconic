import pytest

from reconic.config import TOR_PROXY, apply_anonymity, build_settings
from reconic.core.model import Target
from reconic.modules.ports import PortsModule


def test_egress_proxy_prefers_explicit_then_tor():
    s = build_settings("normal")
    assert s.egress_proxy() is None
    s.tor = True
    assert s.egress_proxy() == TOR_PROXY
    s.proxies = ["http://127.0.0.1:8080"]
    assert s.egress_proxy() == "http://127.0.0.1:8080"  # explicit wins over Tor


def test_apply_anonymity_wires_tor_doh_and_strips_leaky_modules():
    s = build_settings("normal")
    s.modules = ["ports", "headers", "js"]
    s.anonymous = True
    notes = apply_anonymity(s)
    assert s.tor and s.doh and s.rotate_user_agent
    assert "ports" not in s.modules  # raw-socket scanner removed
    assert s.modules == ["headers", "js"]
    assert notes  # banner notes present


def test_apply_anonymity_noop_when_off():
    s = build_settings("normal")
    assert apply_anonymity(s) == []
    assert not s.tor and not s.doh


@pytest.mark.asyncio
async def test_ports_module_skips_in_anonymous_mode():
    s = build_settings("normal")
    s.anonymous = True
    t = Target(domain="example.com", scheme="https")
    # Must return before touching sockets; no transport needed.
    await PortsModule(s).run(t, None)
    assert t.of_kind("open_port") == []
    assert "ports_skipped" in t.meta


@pytest.mark.asyncio
async def test_ports_module_skips_under_tor():
    s = build_settings("normal")
    s.tor = True
    t = Target(domain="example.com", scheme="https")
    await PortsModule(s).run(t, None)
    assert "ports_skipped" in t.meta


@pytest.mark.asyncio
async def test_resolver_doh_parses_answers(monkeypatch):
    from reconic.core import resolver as resolver_mod

    class FakeResp:
        status_code = 200

        def json(self):
            return {"Answer": [{"data": "93.184.216.34."},
                                {"data": "93.184.216.35"}]}

    class FakeClient:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def get(self, *a, **k):
            return FakeResp()

    monkeypatch.setattr(resolver_mod.httpx, "AsyncClient", FakeClient)
    r = resolver_mod.Resolver(doh=True)
    out = await r.resolve("example.com", "A")
    assert out == ["93.184.216.34", "93.184.216.35"]  # trailing dot stripped, sorted


def test_transport_uses_tor_when_set():
    from reconic.config import TOR_PROXY as TP
    s = build_settings("normal")
    s.tor = True
    # egress_proxy is what feeds DoH / is the single source of truth
    assert s.egress_proxy() == TP
