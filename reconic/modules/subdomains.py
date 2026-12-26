"""Subdomain discovery — passive, brute-force and permutation.

This is the widest part of the attack surface map, so it combines three
techniques and then validates everything through DNS:

1. **Passive** — query multiple free certificate-transparency and passive-DNS
   datasets concurrently (see :mod:`reconic.modules.sources`).
2. **Brute-force** — resolve a wordlist of common labels against the domain.
3. **Permutation** — mutate names already discovered (dev-api, api-staging, ...)
   to surface siblings the datasets missed.

Wildcard DNS is detected first and its answer set is filtered out so a catch-all
domain does not drown the results in false positives. Only names that actually
resolve are reported, each tagged with how it was found and its IPs.
"""

from __future__ import annotations

import asyncio
import os

from reconic.core.model import Finding, Target
from reconic.core.resolver import Resolver
from reconic.core.transport import Transport
from reconic.modules import register
from reconic.modules.base import Module
from reconic.modules.sources import KEYED_SOURCES, SOURCES
from reconic.paths import data_file

# Small, high-signal mutation set applied to discovered labels.
_PERMUTE_WORDS = ["dev", "staging", "stage", "test", "qa", "uat", "api",
                  "admin", "internal", "beta", "new", "old", "prod"]

# Hard per-source wall-clock budget for the passive phase (seconds).
_PASSIVE_BUDGET = 35.0


@register
class SubdomainsModule(Module):
    name = "subdomains"
    description = "Passive + brute-force + permutation subdomain discovery"
    order = 20
    needs_transport = True

    async def run(self, target: Target, transport: Transport | None) -> None:
        assert transport is not None
        domain = target.domain
        resolver = Resolver(concurrency=min(500, self.settings.concurrency * 4),
                            timeout=min(5.0, self.settings.timeout),
                            doh=self.settings.doh, proxy=self.settings.egress_proxy())

        wildcard = await resolver.wildcard_ips(domain)
        if wildcard:
            target.meta["wildcard_dns"] = sorted(wildcard)

        candidates: dict[str, str] = {}  # host -> discovery source

        # 1. passive sources (concurrent, fail-soft, each under a hard budget so
        #    one slow provider cannot stall discovery)
        async def _bounded(src):
            return await asyncio.wait_for(src(transport, domain), timeout=_PASSIVE_BUDGET)

        passive_results = await asyncio.gather(
            *(_bounded(src) for src in SOURCES.values()),
            return_exceptions=True,
        )
        for (src_name, _), result in zip(SOURCES.items(), passive_results):
            if isinstance(result, set):
                for host in result:
                    candidates.setdefault(host, f"passive:{src_name}")

        # 1b. keyed sources — only when an API key is present (env or config).
        #     Keyless discovery above stands on its own; these are a bonus.
        for name, (env_var, fn) in KEYED_SOURCES.items():
            key = os.getenv(env_var) or self.settings.api_keys.get(name)
            if not key:
                continue
            try:
                result = await asyncio.wait_for(
                    fn(transport, domain, key), timeout=_PASSIVE_BUDGET
                )
            except Exception:
                continue
            for host in result:
                candidates.setdefault(host, f"api:{name}")

        # 2. brute-force from wordlist
        for label in self._wordlist():
            candidates.setdefault(f"{label}.{domain}", "brute")

        # 3. permutations — only of high-signal passively discovered hosts.
        # Permuting the brute wordlist too would explode into tens of thousands
        # of low-value lookups for no gain.
        passive_hosts = {h for h, src in candidates.items() if src.startswith("passive")}
        for host in self._permute(passive_hosts, domain):
            candidates.setdefault(host, "permute")

        # validate everything via DNS, dropping wildcard false positives
        hosts = list(candidates)
        resolved = await asyncio.gather(*(resolver.resolve(h, "A") for h in hosts))
        for host, ips in zip(hosts, resolved):
            if not ips:
                continue
            ipset = set(ips)
            if wildcard and ipset and ipset.issubset(wildcard):
                continue  # resolves only to the catch-all
            target.add(
                Finding(
                    module=self.name,
                    kind="subdomain",
                    value=host,
                    data={"source": candidates[host], "ips": ips},
                )
            )

    def _wordlist(self) -> list[str]:
        path = data_file("subdomains.txt")
        if self.settings.wordlist:
            from pathlib import Path

            path = Path(self.settings.wordlist)
        try:
            return [
                line.strip().lower()
                for line in path.read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.startswith("#")
            ]
        except OSError:
            return []

    @staticmethod
    def _permute(hosts: set[str], domain: str) -> set[str]:
        out: set[str] = set()
        suffix = f".{domain}"
        for host in hosts:
            if not host.endswith(suffix):
                continue
            label = host[: -len(suffix)]
            if "." in label:  # only permute the left-most label depth
                continue
            for word in _PERMUTE_WORDS:
                out.add(f"{word}-{label}.{domain}")
                out.add(f"{label}-{word}.{domain}")
        return out
