"""Importing this module registers every concrete scan module.

Each import triggers the ``@register`` decorator, populating ``REGISTRY``. New
modules are added here as they come online.
"""

from __future__ import annotations

from reconic.modules import (
    apis,  # noqa: F401
    authz,  # noqa: F401
    blindxss,  # noqa: F401
    cloudstore,  # noqa: F401
    content,  # noqa: F401
    correlate,  # noqa: F401
    crawl,  # noqa: F401
    debugleak,  # noqa: F401
    depconfusion,  # noqa: F401
    dns,  # noqa: F401
    headers,  # noqa: F401
    hostheader,  # noqa: F401
    inject,  # noqa: F401
    js,  # noqa: F401
    jwt,  # noqa: F401
    mailsec,  # noqa: F401
    origin,  # noqa: F401
    paramminer,  # noqa: F401
    ports,  # noqa: F401
    probe,  # noqa: F401
    sqli,  # noqa: F401
    ssrf,  # noqa: F401
    subdomains,  # noqa: F401
    takeover,  # noqa: F401
    tech,  # noqa: F401
    verifysecrets,  # noqa: F401
    vulns,  # noqa: F401
    xxe,  # noqa: F401
)

__all__: list[str] = []
