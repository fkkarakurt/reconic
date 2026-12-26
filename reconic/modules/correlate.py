"""Correlation module — runs last and ties the scan together.

Two jobs:

1. **Cross-asset endpoint verification.** Paths discovered in one host's
   JavaScript are tested against the live target, turning a guessed route into a
   confirmed, reachable endpoint — a signal no single upstream module produces
   on its own.
2. **Attack-path synthesis.** It folds every finding into a short, ranked list
   of attack paths (see :mod:`reconic.core.paths`), including cross-signal
   conclusions, so the output leads with what to act on.
"""

from __future__ import annotations

import asyncio

from reconic.core import paths
from reconic.core.model import Finding, Target
from reconic.core.transport import Transport
from reconic.modules import register
from reconic.modules.base import Module

_MAX_VERIFY = 60


@register
class CorrelateModule(Module):
    name = "correlate"
    description = "Verify leaked endpoints and synthesise ranked attack paths"
    order = 95
    needs_transport = True

    async def run(self, target: Target, transport: Transport | None) -> None:
        assert transport is not None
        await self._verify_endpoints(transport, target)
        for path in paths.build_attack_paths(target):
            target.add(path)

    async def _verify_endpoints(self, transport: Transport, target: Target) -> None:
        # Root-relative paths leaked in JS, tested against the base URL.
        candidates = sorted({
            f.value for f in target.of_kind("js_endpoint")
            if f.value.startswith("/") and not f.value.startswith("//")
        })[:_MAX_VERIFY]
        if not candidates:
            return

        base = target.base_url.rstrip("/")
        results = await asyncio.gather(
            *(transport.get(f"{base}{path}", follow_redirects=False) for path in candidates)
        )
        for path, resp in zip(candidates, results):
            if resp is None or resp.status in (404, 400):
                continue
            # A 2xx/3xx/401/403 on a JS-sourced path confirms it is real.
            target.add(Finding(
                module=self.name, kind="verified_endpoint", value=f"{base}{path}",
                data={"status": resp.status, "source": "js"},
                severity="info",
            ))
