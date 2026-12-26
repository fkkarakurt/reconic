"""Subdomain takeover detection.

A subdomain whose DNS still points at a third-party service that no longer hosts
it (a dangling CNAME to an unclaimed GitHub Pages site, S3 bucket, Heroku app,
etc.) can often be claimed by an attacker — a classic, high-value bug-bounty
finding. Detection here is passive and non-destructive: for each discovered host
we read the CNAME chain and fetch the page once, then match the response against
known "unclaimed service" fingerprints. We never attempt to claim anything; we
only flag the exposure so the operator can verify and report it.
"""

from __future__ import annotations

import asyncio

from reconic.core.model import Finding, Target
from reconic.core.resolver import Resolver
from reconic.core.transport import Transport
from reconic.modules import register
from reconic.modules.base import Module

# service, CNAME substrings (empty = match on body alone), body fingerprint,
# severity. Fingerprints are the public "nothing here" pages these services
# serve for an unclaimed target.
_FINGERPRINTS: list[dict] = [
    {"service": "GitHub Pages", "cname": ["github.io"],
     "fp": "There isn't a GitHub Pages site here", "severity": "high"},
    {"service": "AWS S3", "cname": ["amazonaws.com"],
     "fp": "NoSuchBucket", "severity": "high"},
    {"service": "Heroku", "cname": ["herokuapp.com", "herokudns.com"],
     "fp": "No such app", "severity": "high"},
    {"service": "Shopify", "cname": ["myshopify.com"],
     "fp": "Sorry, this shop is currently unavailable", "severity": "high"},
    {"service": "Fastly", "cname": ["fastly.net"],
     "fp": "Fastly error: unknown domain", "severity": "high"},
    {"service": "Surge.sh", "cname": ["surge.sh"],
     "fp": "project not found", "severity": "high"},
    {"service": "Bitbucket", "cname": ["bitbucket.io"],
     "fp": "Repository not found", "severity": "high"},
    {"service": "Ghost", "cname": ["ghost.io"],
     "fp": "The thing you were looking for is no longer here", "severity": "medium"},
    {"service": "Tumblr", "cname": ["domains.tumblr.com"],
     "fp": "Whatever you were looking for doesn't currently exist at this address",
     "severity": "medium"},
    {"service": "Unbounce", "cname": ["unbouncepages.com"],
     "fp": "The requested URL was not found on this server", "severity": "medium"},
    {"service": "Pantheon", "cname": ["pantheonsite.io"],
     "fp": "The gods are wise, but do not know of the site which you seek",
     "severity": "high"},
    {"service": "Azure", "cname": ["azurewebsites.net", "cloudapp.azure.com",
                                   "trafficmanager.net"],
     "fp": "404 Web Site not found", "severity": "high"},
    {"service": "Readme.io", "cname": ["readme.io"],
     "fp": "Project doesnt exist... yet!", "severity": "medium"},
    {"service": "Webflow", "cname": ["proxy-ssl.webflow.com", "webflow.io"],
     "fp": "The page you are looking for doesn't exist or has been moved",
     "severity": "medium"},
]


@register
class TakeoverModule(Module):
    name = "takeover"
    description = "Detect dangling CNAMEs vulnerable to subdomain takeover"
    order = 42
    needs_transport = True

    async def run(self, target: Target, transport: Transport | None) -> None:
        assert transport is not None
        hosts = {f.value for f in target.of_kind("subdomain")}
        hosts.add(target.domain)
        if not hosts:
            return

        resolver = Resolver(timeout=min(5.0, self.settings.timeout),
                            doh=self.settings.doh, proxy=self.settings.egress_proxy())
        await asyncio.gather(
            *(self._check(transport, resolver, target, h) for h in hosts)
        )

    async def _check(self, transport: Transport, resolver: Resolver,
                     target: Target, host: str) -> None:
        cnames = await resolver.resolve(host, "CNAME")
        cname_blob = " ".join(cnames).lower()

        resp = await transport.get(f"https://{host}")
        if resp is None:
            resp = await transport.get(f"http://{host}")
        if resp is None:
            return
        body = resp.text

        for fp in _FINGERPRINTS:
            cname_match = (not fp["cname"]
                           or any(c in cname_blob for c in fp["cname"]))
            if cname_match and fp["fp"].lower() in body.lower():
                target.add(
                    Finding(
                        module=self.name,
                        kind="subdomain_takeover",
                        value=host,
                        data={"service": fp["service"],
                              "cname": cnames[0] if cnames else ""},
                        severity=fp["severity"],
                    )
                )
                return
