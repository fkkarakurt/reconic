"""The orchestrator.

The engine resolves which modules to run, opens the shared stealth transport
once, and drives each module in ``order``. Modules are isolated: one that raises
is reported and skipped rather than aborting the whole scan. All results land in
a single :class:`Target` for the output layer to render.
"""

from __future__ import annotations

import time

from reconic.config import Settings
from reconic.console import err_console
from reconic.core.model import Target
from reconic.core.transport import Transport
from reconic.modules import REGISTRY
from reconic.modules.base import Module


def select_modules(settings: Settings) -> list[Module]:
    """Instantiate the requested modules (or all of them) in run order."""
    wanted = settings.modules or list(REGISTRY.keys())
    unknown = [name for name in wanted if name not in REGISTRY]
    if unknown:
        raise ValueError(f"unknown module(s): {', '.join(unknown)}")
    classes = [REGISTRY[name] for name in wanted]
    classes.sort(key=lambda c: c.order)
    return [cls(settings) for cls in classes]


async def run_scan(settings: Settings) -> Target:
    target = Target(domain=settings.target, scheme=settings.scheme)
    modules = select_modules(settings)
    needs_transport = any(m.needs_transport for m in modules)

    transport: Transport | None = None
    if needs_transport:
        transport = Transport(settings)
        await transport.__aenter__()

    try:
        for module in modules:
            started = time.monotonic()
            if not settings.silent:
                err_console.print(f"[info]>>[/info] {module.name} [muted]running...[/muted]")
            try:
                await module.run(target, transport if module.needs_transport else None)
            except Exception as exc:  # isolate module failures
                err_console.print(f"[bad]!![/bad] {module.name} failed: {exc}")
                continue
            if not settings.silent:
                took = time.monotonic() - started
                count = len(target.by_module(module.name))
                err_console.print(
                    f"[good]ok[/good] {module.name} "
                    f"[muted]({count} findings, {took:.1f}s)[/muted]"
                )
    finally:
        if transport is not None:
            await transport.__aexit__(None, None, None)
        if transport is not None and transport.waf_vendor:
            target.meta["waf"] = transport.waf_vendor

    return target
