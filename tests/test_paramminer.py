from types import SimpleNamespace

import pytest

from reconic.config import build_settings
from reconic.core.model import Finding, Target
from reconic.modules.paramminer import ParamMinerModule, param_is_live


def test_param_is_live_reflection_and_status():
    assert param_is_live(200, 100, "recxAB", 200, "echo recxAB here") is True
    assert param_is_live(200, 100, "recxAB", 500, "server error") is True  # status change
    assert param_is_live(200, 100, "recxAB", 200, "nothing changed") is False


class FileParamFake:
    """/api/file reflects the `path` parameter; no other param reacts."""

    async def get(self, url, **kw):
        if "path=" in url:
            # echo the canary back (as the real app does in its error message)
            canary = url.split("path=")[1].split("&")[0]
            return SimpleNamespace(status=200, headers={},
                                   text=f"Invalid path {canary}")
        return SimpleNamespace(status=200, headers={}, text="home")


@pytest.mark.asyncio
async def test_mines_path_param_and_emits_endpoint():
    t = Target(domain="x", scheme="http")
    t.add(Finding(module="js", kind="js_endpoint", value="/api/file", data={}))
    await ParamMinerModule(build_settings("normal")).run(t, FileParamFake())
    endpoints = [f for f in t.of_kind("endpoint") if "path" in f.data.get("params", [])]
    assert endpoints, "should discover the reflected 'path' parameter"
    assert "path=1" in endpoints[0].value
    assert "path" in {f.value for f in t.of_kind("parameter")}


class DeadFake:
    async def get(self, url, **kw):
        return SimpleNamespace(status=200, headers={}, text="static page, no params")


@pytest.mark.asyncio
async def test_no_params_discovered_on_static_page():
    t = Target(domain="x", scheme="http")
    await ParamMinerModule(build_settings("normal")).run(t, DeadFake())
    assert t.of_kind("endpoint") == []
