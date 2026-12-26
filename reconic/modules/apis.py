"""API surface exposure — GraphQL introspection and OpenAPI/Swagger specs.

Modern and vibe-coded apps alike leave their API self-documenting: a GraphQL
endpoint with introspection on, or a published OpenAPI/Swagger spec, hands over
the entire request surface — every type, field and operation. That is exactly
the map a human needs to go hunting for business-logic and authorization flaws.
This module finds those, read-only: the introspection probe is a standard read
query, the spec checks are GETs. It maps the surface; it does not exploit it.
"""

from __future__ import annotations

import asyncio
import re

from reconic.core.model import Finding, Target
from reconic.core.transport import Transport
from reconic.modules import register
from reconic.modules.base import Module

_GRAPHQL_PATHS = [
    "/graphql", "/api/graphql", "/v1/graphql", "/graphql/v1", "/query",
    "/api/query", "/graphql/console", "/graphiql",
]
_INTROSPECTION = {"query": "{__schema{queryType{name}}}"}
# A deliberately misspelled meta-field. A server with field suggestions on
# answers with "Did you mean ...", leaking real names even if introspection is off.
_SUGGEST = {"query": "{__typ}"}


def suggestion_leak(text: str) -> bool:
    low = text[:8192].lower()
    return "did you mean" in low

_SPEC_PATHS = [
    "/swagger.json", "/openapi.json", "/v2/api-docs", "/v3/api-docs",
    "/swagger/v1/swagger.json", "/api-docs", "/openapi.yaml", "/swagger.yaml",
    "/.well-known/openapi.json",
]
_SPEC_RE = re.compile(r'("?)(openapi|swagger)\1\s*[:=]', re.IGNORECASE)


def graphql_verdict(status: int, text: str) -> str | None:
    """'introspection' (schema readable), 'endpoint' (present), or None."""
    head = text[:8192]
    if '"__schema"' in head and '"queryType"' in head:
        return "introspection"
    if status in (200, 400, 422):
        low = head.lower()
        if '"errors"' in head and ("query" in low or "graphql" in low or '"locations"' in head):
            return "endpoint"
        if "graphql" in low and "syntax" in low:
            return "endpoint"
    return None


def is_api_spec(text: str) -> bool:
    head = text[:4096]
    if '"paths"' in head and ('"swagger"' in head or '"openapi"' in head):
        return True
    return bool(_SPEC_RE.search(head))


@register
class ApisModule(Module):
    name = "apis"
    description = "Detect GraphQL introspection and exposed OpenAPI/Swagger specs"
    order = 68
    needs_transport = True

    async def run(self, target: Target, transport: Transport | None) -> None:
        assert transport is not None
        base = target.base_url.rstrip("/")
        await asyncio.gather(
            self._graphql(transport, target, base),
            self._specs(transport, target, base),
            self._security_txt(transport, target, base),
        )

    async def _graphql(self, transport: Transport, target: Target, base: str) -> None:
        async def probe(path: str):
            resp = await transport.request(
                "POST", f"{base}{path}", json=_INTROSPECTION, follow_redirects=False
            )
            return path, resp

        for path, resp in await asyncio.gather(*(probe(p) for p in _GRAPHQL_PATHS)):
            if resp is None:
                continue
            verdict = graphql_verdict(resp.status, getattr(resp, "text", "") or "")
            if verdict == "introspection":
                target.add(Finding(
                    module=self.name, kind="graphql_introspection", value=f"{base}{path}",
                    data={"note": "GraphQL introspection is enabled — the full schema "
                                  "(types, fields, mutations) is readable."},
                    severity="medium"))
            elif verdict == "endpoint":
                target.add(Finding(
                    module=self.name, kind="graphql_endpoint", value=f"{base}{path}",
                    data={"note": "GraphQL endpoint present (introspection not confirmed)."},
                    severity="info"))
                # Introspection is off; check whether field suggestions still leak
                # the schema a name at a time.
                sug = await transport.request(
                    "POST", f"{base}{path}", json=_SUGGEST, follow_redirects=False)
                if sug is not None and suggestion_leak(getattr(sug, "text", "") or ""):
                    target.add(Finding(
                        module=self.name, kind="graphql_suggestion", value=f"{base}{path}",
                        data={"note": "Field suggestions are on ('Did you mean'); the "
                                      "schema can be recovered despite introspection "
                                      "being disabled."},
                        severity="medium"))

    async def _specs(self, transport: Transport, target: Target, base: str) -> None:
        async def probe(path: str):
            resp = await transport.get(f"{base}{path}", follow_redirects=False)
            return path, resp

        for path, resp in await asyncio.gather(*(probe(p) for p in _SPEC_PATHS)):
            if resp is None or resp.status != 200:
                continue
            if is_api_spec(getattr(resp, "text", "") or ""):
                target.add(Finding(
                    module=self.name, kind="api_spec", value=f"{base}{path}",
                    data={"note": "OpenAPI/Swagger spec is public — it maps the whole "
                                  "API surface for testing."},
                    severity="low"))

    async def _security_txt(self, transport: Transport, target: Target, base: str) -> None:
        resp = await transport.get(f"{base}/.well-known/security.txt", follow_redirects=False)
        if resp and resp.status == 200 and "contact" in (getattr(resp, "text", "") or "").lower():
            target.add(Finding(
                module=self.name, kind="security_txt", value=f"{base}/.well-known/security.txt",
                data={"note": "security.txt present — defines disclosure scope/contact."},
                severity="info"))
