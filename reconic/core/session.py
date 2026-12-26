"""Scan-state persistence for diff / continuous-recon mode.

Each scan can be snapshotted to a per-domain state file under the user's home.
On the next run with ``--diff`` the current findings are compared against the
stored snapshot and the *new* ones are surfaced — the workflow that turns a
one-off scan into monitoring: re-run on a schedule and only look at what changed.
"""

from __future__ import annotations

import json
from pathlib import Path

from reconic.core.model import Target

STATE_DIR = Path.home() / ".reconic" / "state"


def _state_file(domain: str) -> Path:
    safe = domain.replace("/", "_").replace(":", "_")
    return STATE_DIR / f"{safe}.json"


def _fingerprints(target: Target) -> set[str]:
    return {f"{f.kind}\x00{f.value}" for f in target.findings}


def load_previous(domain: str) -> set[str]:
    path = _state_file(domain)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return set()
    return set(data.get("fingerprints", []))


def save(target: Target) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    payload = {
        "domain": target.domain,
        "fingerprints": sorted(_fingerprints(target)),
    }
    _state_file(target.domain).write_text(
        json.dumps(payload, ensure_ascii=False), encoding="utf-8"
    )


def new_findings(target: Target):
    """Return the findings not present in the stored snapshot for this domain."""
    previous = load_previous(target.domain)
    return [f for f in target.findings if f"{f.kind}\x00{f.value}" not in previous]
