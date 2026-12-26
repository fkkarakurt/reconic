"""Dependency confusion — a quiet, high-value supply-chain finding.

When an application exposes a package manifest, its dependency names leak. Any
name that the build pulls from the public npm registry but that is *not
registered there* can be claimed by anyone: publish that name publicly and a
misconfigured build may fetch the attacker's version instead of the intended
private one. This module reads an exposed ``package.json``, then asks the public
registry whether each dependency exists. Unregistered names are reported as
claimable. Every check is a read-only GET; nothing is published or installed.
"""

from __future__ import annotations

import json
from urllib.parse import quote

from reconic.core.model import Finding, Target
from reconic.core.transport import Transport
from reconic.modules import register
from reconic.modules.base import Module

_MAX_DEPS = 40
_DEP_FIELDS = ("dependencies", "devDependencies", "peerDependencies",
               "optionalDependencies")


def parse_dependencies(text: str) -> list[str]:
    """Extract dependency names from a package.json body; [] if unparseable."""
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return []
    if not isinstance(data, dict):
        return []
    names: list[str] = []
    for field in _DEP_FIELDS:
        block = data.get(field)
        if isinstance(block, dict):
            names.extend(str(k) for k in block)
    # Preserve order, drop duplicates.
    return list(dict.fromkeys(names))


def registry_url(name: str) -> str:
    # Scoped packages (@scope/name) encode the slash as %2f.
    return "https://registry.npmjs.org/" + quote(name, safe="@")


def claimable(status: int) -> bool:
    """A 404 from the registry means the name is unregistered → claimable."""
    return status == 404


@register
class DepConfusionModule(Module):
    name = "depconfusion"
    description = "Dependency confusion: unclaimed packages from an exposed manifest"
    order = 67
    needs_transport = True

    async def run(self, target: Target, transport: Transport | None) -> None:
        assert transport is not None

        url = f"{target.base_url}/package.json"
        resp = await transport.get(url)
        if resp is None or resp.status != 200:
            return
        body = getattr(resp, "text", "") or ""
        deps = parse_dependencies(body)
        if not deps:
            return  # not a real manifest (soft-404 HTML, etc.)

        target.add(Finding(
            module=self.name, kind="exposed_manifest", value=url,
            data={"note": "Package manifest is publicly readable."},
            severity="medium"))

        deps = deps[:_MAX_DEPS]
        for name in deps:
            resp = await transport.get(registry_url(name))
            if resp is not None and claimable(resp.status):
                target.add(Finding(
                    module=self.name, kind="dependency_confusion", value=name,
                    data={"note": "Dependency name is not registered on public npm "
                                  "— claimable. Confirm the build resolves the public "
                                  "registry before reporting.",
                          "registry": "npm"},
                    severity="high"))
