from types import SimpleNamespace

import pytest

from reconic.config import build_settings
from reconic.core.model import Finding, Target
from reconic.modules.verifysecrets import VERIFIABLE, VerifySecretsModule, _check


class ProviderFake:
    """Answers each provider's liveness endpoint. google key is live,
    github token is rejected."""

    async def request(self, method, url, headers=None, params=None, **kw):
        if "googleapis.com" in url:
            return SimpleNamespace(status=200, headers={},
                                   text='{"results":[],"status":"OK"}')
        if "api.github.com/user" in url:
            return SimpleNamespace(status=401, headers={}, text="Bad credentials")
        if "slack.com/api/auth.test" in url:
            return SimpleNamespace(status=200, headers={}, text='{"ok":true}')
        return SimpleNamespace(status=404, headers={}, text="")


@pytest.mark.asyncio
async def test_check_google_live_and_github_dead():
    fake = ProviderFake()
    assert await _check(fake, "google_api_key", "AIzaKEY") is True
    assert await _check(fake, "github_token", "ghp_x") is False
    assert await _check(fake, "slack_token", "xoxb-x") is True
    assert await _check(fake, "unknown_kind", "x") is None


@pytest.mark.asyncio
async def test_check_google_request_denied_is_dead():
    class Denied:
        async def request(self, *a, **k):
            return SimpleNamespace(status=200, headers={},
                                   text='{"status":"REQUEST_DENIED"}')
    assert await _check(Denied(), "google_api_key", "AIzaKEY") is False


def _settings():
    s = build_settings("normal")
    s.verify_secrets = True
    return s


@pytest.mark.asyncio
async def test_module_promotes_live_key_and_marks_dead():
    t = Target(domain="x", scheme="https")
    t.add(Finding(module="js", kind="secret", value="google_api_key: AIzaK",
                  data={"type": "google_api_key", "secret": "AIzaK"}, severity="high"))
    t.add(Finding(module="js", kind="secret", value="github_token: ghp_d",
                  data={"type": "github_token", "secret": "ghp_d"}, severity="critical"))
    await VerifySecretsModule(_settings()).run(t, ProviderFake())

    verified = t.of_kind("secret_verified")
    assert len(verified) == 1
    assert verified[0].data["type"] == "google_api_key"
    assert verified[0].severity == "critical"

    by_val = {f.value: f for f in t.of_kind("secret")}
    assert by_val["google_api_key: AIzaK"].data["verified"] == "live"
    assert by_val["github_token: ghp_d"].data["verified"] == "dead"


@pytest.mark.asyncio
async def test_module_noop_without_flag():
    t = Target(domain="x", scheme="https")
    t.add(Finding(module="js", kind="secret", value="google_api_key: AIzaK",
                  data={"type": "google_api_key", "secret": "AIzaK"}, severity="high"))
    await VerifySecretsModule(build_settings("normal")).run(t, ProviderFake())
    assert t.of_kind("secret_verified") == []


def test_verifiable_set_sane():
    assert "google_api_key" in VERIFIABLE
    assert "aws_access_key" not in VERIFIABLE  # no safe read-only probe
