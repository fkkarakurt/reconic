from types import SimpleNamespace

import pytest

from reconic.config import build_settings
from reconic.core.model import Target
from reconic.modules.debugleak import DebugLeakModule, detect_debug


def test_detect_django_debug_high():
    body = "... You're seeing this error because you have DEBUG = True ..."
    assert detect_debug(body) == ("Django DEBUG=True", "high")


def test_detect_prefers_strongest_signature():
    body = "Whitelabel Error Page ... Traceback (most recent call last): ..."
    label, severity = detect_debug(body)
    assert severity == "high"


def test_detect_clean_page_is_none():
    assert detect_debug("<html><body>Welcome</body></html>") is None


class DebugFake:
    async def get(self, url, **kw):
        return SimpleNamespace(status=500, text="Werkzeug Debugger: werkzeug.debug active")


@pytest.mark.asyncio
async def test_module_reports_once_per_framework():
    t = Target(domain="example.com")
    await DebugLeakModule(build_settings("normal")).run(t, DebugFake())
    hits = t.of_kind("debug_disclosure")
    # both probes trigger the same framework -> deduped to one finding
    assert len(hits) == 1
    assert hits[0].severity == "high"
