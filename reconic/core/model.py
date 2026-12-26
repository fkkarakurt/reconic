"""The target model — a single correlated view of an attack surface.

Modules do not print isolated tables and forget them; they contribute findings
to one :class:`Target`. That lets later stages correlate across modules (an open
port on a host that also runs an outdated framework with a known CVE, for
example) and lets the output layer emit one coherent document in any format.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Finding:
    """One atomic observation produced by a module."""

    module: str
    kind: str                      # e.g. "subdomain", "open_port", "endpoint"
    value: str                     # the primary identifier
    data: dict[str, Any] = field(default_factory=dict)
    severity: str = "info"         # info | low | medium | high | critical

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Target:
    domain: str
    scheme: str = "https"
    findings: list[Finding] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)

    @property
    def base_url(self) -> str:
        return f"{self.scheme}://{self.domain}"

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def of_kind(self, kind: str) -> list[Finding]:
        return [f for f in self.findings if f.kind == kind]

    def by_module(self, module: str) -> list[Finding]:
        return [f for f in self.findings if f.module == module]

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "scheme": self.scheme,
            "meta": self.meta,
            "findings": [f.to_dict() for f in self.findings],
        }
