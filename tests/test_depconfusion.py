from types import SimpleNamespace

import pytest

from reconic.config import build_settings
from reconic.core.model import Target
from reconic.modules.depconfusion import (
    DepConfusionModule,
    claimable,
    parse_dependencies,
    registry_url,
)

_MANIFEST = """{
  "name": "app",
  "dependencies": {"react": "^18.0.0", "@acme/internal-utils": "1.2.3"},
  "devDependencies": {"jest": "^29"}
}"""


def test_parse_dependencies():
    deps = parse_dependencies(_MANIFEST)
    assert deps == ["react", "@acme/internal-utils", "jest"]
    assert parse_dependencies("not json") == []
    assert parse_dependencies("[1,2,3]") == []


def test_registry_url_scoped():
    assert registry_url("react") == "https://registry.npmjs.org/react"
    assert registry_url("@acme/x") == "https://registry.npmjs.org/@acme%2Fx"


def test_claimable():
    assert claimable(404) is True
    assert claimable(200) is False


class RegistryFake:
    """package.json is exposed; the scoped internal package is unregistered."""

    async def get(self, url, **kw):
        if url.endswith("/package.json"):
            return SimpleNamespace(status=200, headers={}, text=_MANIFEST)
        if "registry.npmjs.org" in url:
            # the internal scoped package 404s; public ones exist
            status = 404 if "%2F" in url or "internal" in url else 200
            return SimpleNamespace(status=status, headers={}, text="")
        return SimpleNamespace(status=404, headers={}, text="")


@pytest.mark.asyncio
async def test_flags_unclaimed_internal_package():
    t = Target(domain="x", scheme="https")
    await DepConfusionModule(build_settings("normal")).run(t, RegistryFake())
    assert t.of_kind("exposed_manifest")
    claimed = [f.value for f in t.of_kind("dependency_confusion")]
    assert claimed == ["@acme/internal-utils"]  # only the unregistered one


class NoManifestFake:
    async def get(self, url, **kw):
        return SimpleNamespace(status=404, headers={}, text="Not Found")


@pytest.mark.asyncio
async def test_noop_without_manifest():
    t = Target(domain="x", scheme="https")
    await DepConfusionModule(build_settings("normal")).run(t, NoManifestFake())
    assert t.of_kind("exposed_manifest") == []
    assert t.of_kind("dependency_confusion") == []


class SoftFourOhFourFake:
    """Returns 200 with an HTML page for package.json (soft-404)."""

    async def get(self, url, **kw):
        return SimpleNamespace(status=200, headers={}, text="<html>home</html>")


@pytest.mark.asyncio
async def test_soft_404_html_is_not_a_manifest():
    t = Target(domain="x", scheme="https")
    await DepConfusionModule(build_settings("normal")).run(t, SoftFourOhFourFake())
    assert t.of_kind("exposed_manifest") == []
