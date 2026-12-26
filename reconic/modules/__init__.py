"""Scan modules.

Each module subclasses :class:`reconic.modules.base.Module`, declares a unique
``name`` and ``order``, and contributes findings to the shared target model.
The registry below is how the engine and CLI discover what can run.
"""

from __future__ import annotations

from reconic.modules.base import Module

# Populated as modules are migrated onto the new engine. Order of registration
# does not matter; each Module carries its own ``order`` for scheduling.
REGISTRY: dict[str, type[Module]] = {}


def register(cls: type[Module]) -> type[Module]:
    REGISTRY[cls.name] = cls
    return cls
