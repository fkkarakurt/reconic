"""Deterministic tests for passive-source parsing (no network).

A fake transport returns canned payloads so we verify each source extracts and
scopes hostnames correctly, independent of whether the live provider is up.
"""

import json
from types import SimpleNamespace

import pytest

from reconic.modules import sources

DOMAIN = "example.com"


class FakeTransport:
    def __init__(self, payload: str, status: int = 200):
        self.payload = payload
        self.status = status

    async def get(self, url, **kwargs):
        return SimpleNamespace(status=self.status, text=self.payload, url=url)


@pytest.mark.asyncio
async def test_crtsh_parses_name_value_and_common_name():
    payload = json.dumps(
        [
            {"name_value": "a.example.com\nb.example.com", "common_name": "c.example.com"},
            {"name_value": "*.example.com", "common_name": "example.com"},
            {"name_value": "evil.com", "common_name": "other.net"},  # out of scope
        ]
    )
    got = await sources.from_crtsh(FakeTransport(payload), DOMAIN)
    assert got == {"a.example.com", "b.example.com", "c.example.com", "example.com"}


@pytest.mark.asyncio
async def test_hackertarget_parses_csv():
    payload = "a.example.com,1.2.3.4\nb.example.com,5.6.7.8\n"
    got = await sources.from_hackertarget(FakeTransport(payload), DOMAIN)
    assert got == {"a.example.com", "b.example.com"}


@pytest.mark.asyncio
async def test_hackertarget_handles_quota_message():
    got = await sources.from_hackertarget(FakeTransport("API count exceeded"), DOMAIN)
    assert got == set()


@pytest.mark.asyncio
async def test_certspotter_parses_dns_names():
    payload = json.dumps([{"dns_names": ["x.example.com", "*.example.com", "evil.com"]}])
    got = await sources.from_certspotter(FakeTransport(payload), DOMAIN)
    assert got == {"x.example.com", "example.com"}


@pytest.mark.asyncio
async def test_wayback_extracts_hosts_from_urls():
    payload = json.dumps(
        [["original"], ["https://a.example.com/x"], ["http://b.example.com:80/y?z=1"]]
    )
    got = await sources.from_wayback(FakeTransport(payload), DOMAIN)
    assert got == {"a.example.com", "b.example.com"}


@pytest.mark.asyncio
async def test_non_200_returns_empty():
    got = await sources.from_certspotter(FakeTransport("[]", status=403), DOMAIN)
    assert got == set()


@pytest.mark.asyncio
async def test_securitytrails_prefixes_domain():
    payload = json.dumps({"subdomains": ["api", "www"]})
    got = await sources.from_securitytrails(FakeTransport(payload), DOMAIN, "k")
    assert got == {"api.example.com", "www.example.com"}


@pytest.mark.asyncio
async def test_virustotal_reads_data_ids():
    payload = json.dumps({"data": [{"id": "a.example.com"}, {"id": "b.example.com"}]})
    got = await sources.from_virustotal(FakeTransport(payload), DOMAIN, "k")
    assert got == {"a.example.com", "b.example.com"}


@pytest.mark.asyncio
async def test_shodan_prefixes_domain():
    payload = json.dumps({"subdomains": ["mail", "vpn"]})
    got = await sources.from_shodan(FakeTransport(payload), DOMAIN, "k")
    assert got == {"mail.example.com", "vpn.example.com"}


def test_keyed_sources_are_registered():
    assert {"securitytrails", "virustotal", "shodan"} <= set(sources.KEYED_SOURCES)


def test_clean_scopes_and_normalises():
    raw = ["A.EXAMPLE.COM", "*.example.com", " b.example.com ", "evil.com", "example.com"]
    assert sources._clean(raw, DOMAIN) == {"a.example.com", "example.com", "b.example.com"}
