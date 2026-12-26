from types import SimpleNamespace

import pytest

from reconic.config import build_settings
from reconic.core.model import Target
from reconic.modules.apis import ApisModule, graphql_verdict, is_api_spec


def test_graphql_verdict_introspection():
    body = '{"data":{"__schema":{"queryType":{"name":"Query"}}}}'
    assert graphql_verdict(200, body) == "introspection"


def test_graphql_verdict_endpoint_without_introspection():
    body = '{"errors":[{"message":"must provide query string","locations":[]}]}'
    assert graphql_verdict(400, body) == "endpoint"


def test_graphql_verdict_none_for_plain_404():
    assert graphql_verdict(404, "<html>not found</html>") is None


def test_is_api_spec_json_and_yaml():
    assert is_api_spec('{"openapi":"3.0.0","paths":{"/x":{}}}')
    assert is_api_spec('{"swagger":"2.0","paths":{}}')
    assert is_api_spec("openapi: 3.0.1\npaths:\n  /x: {}")
    assert not is_api_spec("<html><body>hello</body></html>")


class ApiFake:
    """GraphQL introspection open at /graphql; swagger at /openapi.json."""

    async def get(self, url, **kw):
        if url.endswith("example.com/openapi.json"):
            return SimpleNamespace(status=200, text='{"openapi":"3.0.0","paths":{"/u":{}}}')
        return SimpleNamespace(status=404, text="nope")

    async def request(self, method, url, **kw):
        if url.endswith("example.com/graphql"):
            return SimpleNamespace(
                status=200, text='{"data":{"__schema":{"queryType":{"name":"Query"}}}}')
        return SimpleNamespace(status=404, text="nope")


@pytest.mark.asyncio
async def test_module_flags_introspection_and_spec():
    t = Target(domain="example.com")
    await ApisModule(build_settings("normal")).run(t, ApiFake())
    assert len(t.of_kind("graphql_introspection")) == 1
    assert t.of_kind("graphql_introspection")[0].severity == "medium"
    assert len(t.of_kind("api_spec")) == 1
