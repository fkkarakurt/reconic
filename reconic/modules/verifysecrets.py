"""Live validation of discovered credentials — the difference between a maybe
and a bounty.

A regex match for an API key is a *candidate*; a triager pays for a *confirmed*
live key. This module takes each secret the scan already found and makes one
benign, read-only call to that secret's own provider — an auth/identity check,
never a mutating or data-reading action — to learn whether it still works. A key
that authenticates is re-reported as verified and critical; one that is rejected
is marked dead so it can be deprioritised.

It is opt-in (``--verify-secrets``) because it sends the discovered key to its
provider. The key only ever goes to the service it belongs to, never anywhere
else, and no identifying information about the operator is attached.
"""

from __future__ import annotations

import asyncio

from reconic.core.model import Finding, Target
from reconic.core.transport import Transport
from reconic.modules import register
from reconic.modules.base import Module


async def _check(transport: Transport, kind: str, secret: str) -> bool | None:
    """Return True (live), False (rejected) or None (can't tell) for a key.

    Every probe is a read-only identity/scope check on the provider's own API.
    """
    try:
        if kind == "google_api_key":
            r = await transport.request(
                "GET",
                "https://maps.googleapis.com/maps/api/geocode/json",
                params={"address": "1", "key": secret})
            if r is None:
                return None
            status = (r.text or "")
            if '"REQUEST_DENIED"' in status:
                return False
            # OK / ZERO_RESULTS / OVER_QUERY_LIMIT all mean the key authenticated.
            return any(s in status for s in ('"OK"', '"ZERO_RESULTS"',
                                             '"OVER_QUERY_LIMIT"'))

        if kind == "github_token":
            r = await transport.request(
                "GET", "https://api.github.com/user",
                headers={"Authorization": f"token {secret}",
                         "Accept": "application/vnd.github+json"})
            return None if r is None else r.status == 200

        if kind == "slack_token":
            r = await transport.request(
                "POST", "https://slack.com/api/auth.test",
                headers={"Authorization": f"Bearer {secret}"})
            if r is None:
                return None
            return '"ok":true' in (r.text or "").replace(" ", "")

        if kind == "stripe_live_key":
            # Reading the account balance is the standard benign liveness check.
            r = await transport.request(
                "GET", "https://api.stripe.com/v1/balance",
                headers={"Authorization": f"Bearer {secret}"})
            return None if r is None else r.status == 200

        if kind == "sendgrid_key":
            r = await transport.request(
                "GET", "https://api.sendgrid.com/v3/scopes",
                headers={"Authorization": f"Bearer {secret}"})
            return None if r is None else r.status == 200

        if kind == "gitlab_pat":
            r = await transport.request(
                "GET", "https://gitlab.com/api/v4/user",
                headers={"PRIVATE-TOKEN": secret})
            return None if r is None else r.status == 200

        if kind == "npm_token":
            r = await transport.request(
                "GET", "https://registry.npmjs.org/-/whoami",
                headers={"Authorization": f"Bearer {secret}"})
            return None if r is None else r.status == 200

        if kind == "mailgun_key":
            # HTTP basic auth (api:KEY); listing domains is read-only.
            r = await transport.request(
                "GET", "https://api.mailgun.net/v3/domains",
                auth=("api", secret))
            return None if r is None else r.status == 200

        if kind == "digitalocean_token":
            r = await transport.request(
                "GET", "https://api.digitalocean.com/v2/account",
                headers={"Authorization": f"Bearer {secret}"})
            return None if r is None else r.status == 200

        if kind == "figma_token":
            r = await transport.request(
                "GET", "https://api.figma.com/v1/me",
                headers={"X-Figma-Token": secret})
            return None if r is None else r.status == 200

        if kind == "dropbox_token":
            r = await transport.request(
                "POST", "https://api.dropboxapi.com/2/users/get_current_account",
                headers={"Authorization": f"Bearer {secret}"})
            return None if r is None else r.status == 200

        if kind == "newrelic_key":
            r = await transport.request(
                "GET", "https://api.newrelic.com/v2/applications.json",
                headers={"X-Api-Key": secret})
            return None if r is None else r.status == 200

        if kind == "github_fine_pat":
            r = await transport.request(
                "GET", "https://api.github.com/user",
                headers={"Authorization": f"Bearer {secret}",
                         "Accept": "application/vnd.github+json"})
            return None if r is None else r.status == 200
    except Exception:
        return None
    return None  # unknown type: no safe read-only probe


# Secret kinds we know how to validate read-only.
VERIFIABLE = frozenset({"google_api_key", "github_token", "slack_token",
                        "stripe_live_key", "sendgrid_key", "gitlab_pat",
                        "npm_token", "mailgun_key", "digitalocean_token",
                        "figma_token", "dropbox_token", "newrelic_key",
                        "github_fine_pat"})


@register
class VerifySecretsModule(Module):
    name = "verifysecrets"
    description = "Confirm whether discovered credentials are live (--verify-secrets)"
    order = 97  # after js/correlate have surfaced the secrets
    needs_transport = True

    async def run(self, target: Target, transport: Transport | None) -> None:
        assert transport is not None
        if not getattr(self.settings, "verify_secrets", False):
            return

        seen: set[str] = set()
        jobs: list[tuple[Finding, str, str]] = []
        for f in target.of_kind("secret"):
            kind = f.data.get("type")
            secret = f.data.get("secret")
            if not secret or kind not in VERIFIABLE or secret in seen:
                continue
            seen.add(secret)
            jobs.append((f, kind, secret))

        results = await asyncio.gather(
            *(_check(transport, kind, secret) for _, kind, secret in jobs))

        for (finding, kind, secret), live in zip(jobs, results):
            if live is True:
                finding.data["verified"] = "live"
                target.add(Finding(
                    module=self.name, kind="secret_verified",
                    value=f"{kind}: {secret}",
                    data={"type": kind, "note": "Credential is LIVE — confirmed "
                          "by a read-only call to the provider."},
                    severity="critical"))
            elif live is False:
                finding.data["verified"] = "dead"
