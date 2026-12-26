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
    for k in ("gitlab_pat", "npm_token", "mailgun_key", "digitalocean_token",
              "figma_token", "dropbox_token", "newrelic_key", "github_fine_pat"):
        assert k in VERIFIABLE


@pytest.mark.asyncio
async def test_check_new_providers():
    class Fake:
        async def request(self, method, url, headers=None, auth=None, **kw):
            live = (("gitlab.com/api/v4/user" in url)
                    or ("registry.npmjs.org" in url)
                    or ("api.mailgun.net" in url and auth == ("api", "key-live")))
            return SimpleNamespace(status=200 if live else 403, headers={}, text="")
    f = Fake()
    assert await _check(f, "gitlab_pat", "glpat-x") is True
    assert await _check(f, "npm_token", "npm_x") is True
    assert await _check(f, "mailgun_key", "key-live") is True
    assert await _check(f, "mailgun_key", "key-wrong") is False


def test_new_secret_patterns_match():
    import re

    from reconic.modules.js import _SECRET_PATTERNS
    pats = {name: pat for name, pat, _ in _SECRET_PATTERNS}
    assert re.search(pats["gitlab_pat"], "x glpat-" + "abcdef1234567890ABCD y")
    assert re.search(pats["npm_token"], "npm_" + "a" * 36)
    assert re.search(pats["sendgrid_key"], "SG." + "a" * 22 + "." + "b" * 43)
    assert re.search(pats["digitalocean_token"], "dop_v1_" + "a" * 64)
    assert re.search(pats["figma_token"], "figd_" + "A" * 45)
    assert re.search(pats["github_fine_pat"], "github_pat_" + "A" * 82)


@pytest.mark.asyncio
async def test_check_single_token_providers():
    class Fake:
        async def request(self, method, url, headers=None, **kw):
            ok = (("api.digitalocean.com" in url and headers.get("Authorization"))
                  or ("api.figma.com" in url and headers.get("X-Figma-Token"))
                  or ("newrelic.com" in url and headers.get("X-Api-Key")))
            return SimpleNamespace(status=200 if ok else 401, headers={}, text="")
    f = Fake()
    assert await _check(f, "digitalocean_token", "dop_v1_x") is True
    assert await _check(f, "figma_token", "figd_x") is True
    assert await _check(f, "newrelic_key", "NRAK-x") is True
