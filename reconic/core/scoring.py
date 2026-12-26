"""Risk scoring and cross-module correlation.

Findings on their own are a flat list; a bug-bounty operator wants to know where
to look first. ``score`` rolls the severity of every finding into a single 0-100
exposure score and a letter grade, and ``correlate`` reshapes findings into a
host-centric view (host -> IPs, ports, tech, endpoints, secrets) so related
observations sit together instead of scattered across module tables.
"""

from __future__ import annotations

import math
from collections import Counter
from typing import Any

from reconic.core.model import Target

_WEIGHTS = {"critical": 40.0, "high": 20.0, "medium": 8.0, "low": 3.0, "info": 0.0}


def score(target: Target) -> dict[str, Any]:
    counts: Counter[str] = Counter(f.severity for f in target.findings)
    raw = sum(_WEIGHTS.get(sev, 0.0) * n for sev, n in counts.items())
    # Saturating curve: lots of low-severity noise can't fake a critical score,
    # and a single critical already lands high.
    value = round(100 * (1 - math.exp(-raw / 60.0)))
    grade = _grade(value)
    return {"score": value, "grade": grade, "severity_counts": dict(counts)}


def _grade(value: int) -> str:
    if value >= 80:
        return "F"
    if value >= 60:
        return "D"
    if value >= 40:
        return "C"
    if value >= 20:
        return "B"
    return "A"


def correlate(target: Target) -> dict[str, dict[str, Any]]:
    """Group findings by host into a correlated attack-surface view."""
    apex = target.domain
    hosts: dict[str, dict[str, Any]] = {}

    def host_entry(name: str) -> dict[str, Any]:
        return hosts.setdefault(
            name,
            {"ips": set(), "ports": [], "technologies": [],
             "endpoints": [], "secrets": [], "paths": [], "waf": None,
             "takeover": None},
        )

    for f in target.findings:
        if f.kind == "subdomain":
            entry = host_entry(f.value)
            entry["ips"].update(f.data.get("ips", []))
        elif f.kind == "open_port":
            host_entry(apex)["ports"].append(
                {"port": f.value, "service": f.data.get("service")}
            )
        elif f.kind == "technology":
            host_entry(apex)["technologies"].append(f.value)
        elif f.kind == "js_endpoint":
            host_entry(apex)["endpoints"].append(f.value)
        elif f.kind == "secret":
            host_entry(apex)["secrets"].append(f.value)
        elif f.kind == "path":
            host_entry(apex)["paths"].append(
                {"url": f.value, "severity": f.severity, **f.data}
            )
        elif f.kind == "waf":
            host_entry(apex)["waf"] = f.value
        elif f.kind == "subdomain_takeover":
            host_entry(f.value)["takeover"] = f.data.get("service", "unknown")

    # make sets JSON-serialisable
    for entry in hosts.values():
        entry["ips"] = sorted(entry["ips"])
    return hosts
