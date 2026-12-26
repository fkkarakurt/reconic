"""Content discovery — recursive directory and file brute-forcing.

Quality here means *not drowning the user in false positives*. Before scanning a
directory we fetch a random path to learn how it answers for things that do not
exist (its "soft-404" baseline: status and body size). A candidate only counts
as a hit when it deviates from that baseline, which is what separates a useful
run from thousands of 200-that-means-nothing lines.

High-value paths (version-control metadata, dotenv files, backups, config dumps)
are always probed and reported at raised severity, because those are the finds
that turn a scan into a bug-bounty submission.
"""

from __future__ import annotations

import asyncio
import secrets
import time

from reconic.core import evasion
from reconic.core.model import Finding, Target
from reconic.core.transport import Transport
from reconic.modules import register
from reconic.modules.base import Module
from reconic.paths import data_file

# Cap how many blocked paths we spend bypass attempts on, to bound requests.
_MAX_BYPASS_TARGETS = 20

# Wall-clock budget for the brute-force sweep. A slow or throttled host (a WAF
# backing us off) must not stall the whole scan: sensitive paths are probed
# first, then we stop issuing new directories once the budget is spent.
_TIME_BUDGET = 90.0

# Always-probed sensitive paths -> severity. These are the high-signal leaks.
_SENSITIVE: dict[str, str] = {
    ".git/HEAD": "high",
    ".git/config": "high",
    ".env": "critical",
    ".env.local": "critical",
    ".env.production": "critical",
    ".svn/entries": "high",
    ".hg/store": "medium",
    ".DS_Store": "low",
    "backup.zip": "high",
    "backup.tar.gz": "high",
    "backup.sql": "high",
    "db.sql": "high",
    "dump.sql": "high",
    "config.php.bak": "high",
    "wp-config.php.bak": "critical",
    ".htpasswd": "high",
    "id_rsa": "critical",
    ".aws/credentials": "critical",
    "phpinfo.php": "medium",
    "server-status": "medium",
    "actuator/env": "high",
    "actuator/heapdump": "high",
    "swagger.json": "low",
    "api-docs": "low",
    ".well-known/security.txt": "info",
}

# Statuses worth reporting (everything else, incl. 404, is noise).
_REPORT_CODES = frozenset({200, 201, 202, 203, 204, 206,
                           301, 302, 307, 308,
                           401, 403, 405, 500})


@register
class ContentModule(Module):
    name = "content"
    description = "Recursive directory/file discovery with soft-404 filtering"
    order = 50
    needs_transport = True

    async def run(self, target: Target, transport: Transport | None) -> None:
        assert transport is not None
        words = self._wordlist()
        depth = max(1, self.settings.content_depth)

        scanned_dirs: set[str] = set()
        queue: list[tuple[str, int]] = [(target.base_url.rstrip("/"), 0)]
        blocked: list[tuple[str, str]] = []  # (base, path) pairs returning 401/403
        deadline = time.monotonic() + _TIME_BUDGET

        while queue:
            if time.monotonic() > deadline:
                target.meta["content_truncated"] = True
                break
            base, level = queue.pop(0)
            if base in scanned_dirs:
                continue
            scanned_dirs.add(base)

            baseline = await self._baseline(transport, base)
            candidates = self._candidates(words)
            results = await asyncio.gather(
                *(self._probe(transport, base, path, baseline) for path in candidates)
            )
            for path, finding in zip(candidates, results):
                if finding is None:
                    continue
                target.add(finding)
                if finding.data.get("status") in (401, 403):
                    blocked.append((base, path))
                # Recurse into directory-like hits within the depth budget.
                if (level + 1 < depth
                        and finding.data.get("status") in (200, 301, 302)
                        and not finding.value.rsplit("/", 1)[-1].count(".")):
                    queue.append((finding.value.rstrip("/"), level + 1))

        if self.settings.bypass and blocked:
            await self._bypass(transport, target, blocked)

    async def _bypass(
        self, transport: Transport, target: Target, blocked: list[tuple[str, str]]
    ) -> None:
        """Test well-known 401/403 bypass variants against blocked paths."""
        for base, path in blocked[:_MAX_BYPASS_TARGETS]:
            original = f"{base}/{path}"

            # 1. path-spelling mutations
            for mutation in evasion.path_mutations(path):
                resp = await transport.get(f"{base}{mutation}", follow_redirects=False)
                if resp is not None and resp.status == 200:
                    target.add(Finding(
                        module=self.name, kind="access_bypass",
                        value=f"{base}{mutation}",
                        data={"blocked": original, "technique": f"path:{mutation}"},
                        severity="high",
                    ))
                    break
            else:
                # 2. override-header tricks (only if path mutation didn't work)
                for headers in evasion.header_bypasses(path):
                    resp = await transport.get(
                        original, headers=headers, follow_redirects=False
                    )
                    if resp is not None and resp.status == 200:
                        trick = ", ".join(f"{k}: {v}" for k, v in headers.items())
                        target.add(Finding(
                            module=self.name, kind="access_bypass", value=original,
                            data={"blocked": original, "technique": f"header:{trick}"},
                            severity="high",
                        ))
                        break

    async def _baseline(self, transport: Transport, base: str) -> tuple[int, int]:
        """Learn how this directory answers for a non-existent path."""
        probe = f"{base}/{secrets.token_hex(12)}"
        resp = await transport.get(probe, follow_redirects=False)
        if resp is None:
            return (404, 0)
        return (resp.status, len(resp.text))

    async def _probe(
        self, transport: Transport, base: str, path: str, baseline: tuple[int, int]
    ) -> Finding | None:
        url = f"{base}/{path}"
        resp = await transport.get(url, follow_redirects=False)
        if resp is None or resp.status not in _REPORT_CODES:
            return None

        b_status, b_len = baseline
        length = len(resp.text)
        # Soft-404 filter: same status as the catch-all and near-identical size.
        if resp.status == b_status and b_status == 200:
            if abs(length - b_len) <= max(48, int(b_len * 0.15)):
                return None

        severity = _SENSITIVE.get(path, "info")
        data = {"status": resp.status, "length": length}
        location = resp.headers.get("location")
        if location:
            data["location"] = location
        return Finding(
            module=self.name,
            kind="path",
            value=url,
            data=data,
            severity=severity,
        )

    def _candidates(self, words: list[str]) -> list[str]:
        exts = [e.lstrip(".") for e in self.settings.extensions]
        out: list[str] = []
        for word in words:
            out.append(word)
            for ext in exts:
                out.append(f"{word}.{ext}")
        out.extend(_SENSITIVE.keys())
        # de-duplicate while preserving order
        seen: set[str] = set()
        uniq = []
        for item in out:
            if item not in seen:
                seen.add(item)
                uniq.append(item)
        return uniq

    def _wordlist(self) -> list[str]:
        path = data_file("content.txt")
        if self.settings.wordlist:
            from pathlib import Path

            path = Path(self.settings.wordlist)
        try:
            return [
                line.strip().lstrip("/")
                for line in path.read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.startswith("#")
            ]
        except OSError:
            return []
