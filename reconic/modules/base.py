"""Base class that every scan module implements.

A module is a small, self-contained unit of reconnaissance. It receives the
shared :class:`Target`, the :class:`Settings`, and (for HTTP work) the shared
stealth :class:`Transport`. It must be async and must funnel findings back into
the target rather than printing them directly, so output formatting stays in one
place.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from reconic.config import Settings
from reconic.core.model import Target
from reconic.core.transport import Transport


class Module(ABC):
    #: unique CLI name, e.g. "subdomains"
    name: str = ""
    #: human-readable one-liner shown in --help / listings
    description: str = ""
    #: lower runs earlier; lets discovery feed later correlation
    order: int = 100
    #: whether this module needs the shared HTTP transport
    needs_transport: bool = True

    def __init__(self, settings: Settings):
        self.settings = settings

    @abstractmethod
    async def run(self, target: Target, transport: Transport | None) -> None:
        """Perform the scan and attach findings to ``target``."""
        raise NotImplementedError
