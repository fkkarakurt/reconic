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
    {"service": "Vercel", "cname": ["vercel-dns.com", "vercel.app", "zeit.co"],
     "fp": "The deployment could not be found on Vercel", "severity": "high"},
    {"service": "Netlify", "cname": ["netlify.app", "netlify.com"],
     "fp": "Not found - Request ID", "severity": "medium"},
    {"service": "Ngrok", "cname": ["ngrok.io"],
     "fp": "not found", "severity": "high"},
    {"service": "Gemfury", "cname": ["furyns.com"],
     "fp": "404: This page could not be found", "severity": "high"},
    {"service": "Help Scout", "cname": ["helpscoutdocs.com"],
     "fp": "No settings were found for this company", "severity": "high"},
    {"service": "Intercom", "cname": ["custom.intercom.help"],
     "fp": "Uh oh. That page doesn't exist", "severity": "high"},
    {"service": "JetBrains", "cname": ["myjetbrains.com"],
     "fp": "is not a registered InCloud YouTrack", "severity": "high"},
    {"service": "LaunchRock", "cname": ["launchrock.com"],
     "fp": "It looks like you may have taken a wrong turn somewhere",
     "severity": "medium"},
    {"service": "Strikingly", "cname": ["s.strikinglydns.com"],
     "fp": "But if you're looking to build your own website", "severity": "medium"},
    {"service": "Teamwork", "cname": ["teamwork.com"],
     "fp": "Oops - We didn't find your site", "severity": "high"},
    {"service": "UserVoice", "cname": ["uservoice.com"],
     "fp": "This UserVoice subdomain is currently available", "severity": "high"},
    {"service": "Agile CRM", "cname": ["agilecrm.com"],
     "fp": "Sorry, this page is no longer available", "severity": "medium"},
    {"service": "Big Cartel", "cname": ["bigcartel.com"],
     "fp": "Oops! We couldn", "severity": "medium"},
    {"service": "Canny", "cname": ["canny.io"],
     "fp": "Company Not Found", "severity": "high"},
    {"service": "GetResponse", "cname": ["gr8.com"],
     "fp": "With GetResponse Landing Pages, lead generation has never been easier",
     "severity": "medium"},
    {"service": "Help Juice", "cname": ["helpjuice.com"],
     "fp": "We could not find what you're looking for", "severity": "medium"},
    {"service": "Instapage", "cname": ["pageserve.co", "secure.instapage.com"],
     "fp": "You've Discovered A Missing Link", "severity": "medium"},
    {"service": "Short.io", "cname": ["cname.short.io"],
     "fp": "Link does not exist", "severity": "high"},
    {"service": "Anima", "cname": ["animaapp.io"],
     "fp": "If this is your website and you've just created it", "severity": "medium"},
    {"service": "Kinsta", "cname": ["kinsta.cloud"],
     "fp": "No Site For Domain", "severity": "high"},
]

# Provider apexes where a CNAME pointing at a target that no longer resolves
# (NXDOMAIN) is itself strong evidence of a dangling, claimable record — even
# when the service serves no recognisable body.
_DANGLING_PROVIDERS = (
    "s3.amazonaws.com", "github.io", "herokuapp.com", "herokudns.com",
    "myshopify.com", "fastly.net", "surge.sh", "bitbucket.io", "ghost.io",
    "pantheonsite.io", "azurewebsites.net", "cloudapp.azure.com",
    "trafficmanager.net", "readme.io", "webflow.io", "vercel-dns.com",
    "netlify.app", "ngrok.io", "furyns.com", "helpscoutdocs.com",
    "myjetbrains.com", "launchrock.com", "cloudfront.net", "wpengine.com",
)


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

        # Dangling CNAME: the record points at a known provider whose target no
        # longer resolves. This is checked first because the HTTP fetch below
        # would fail outright in exactly this case.
        provider = next((p for p in _DANGLING_PROVIDERS if p in cname_blob), None)
        if provider and cnames:
            target_resolves = await resolver.resolve(cnames[-1], "A")
            if not target_resolves:
                target.add(Finding(
                    module=self.name, kind="subdomain_takeover", value=host,
                    data={"service": provider, "cname": cnames[-1],
                          "note": "Dangling CNAME: points at a known service whose "
                                  "target no longer resolves (NXDOMAIN) — likely "
                                  "claimable. Verify before reporting."},
                    severity="high"))
                return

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
