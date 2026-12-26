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

from reconic.core.model import Finding, Target
from reconic.core.transport import Transport
from reconic.modules import register
from reconic.modules.base import Module
from reconic.paths import data_file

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

        while queue:
            base, level = queue.pop(0)
            if base in scanned_dirs:
                continue
            scanned_dirs.add(base)

            baseline = await self._baseline(transport, base)
            candidates = self._candidates(words)
            results = await asyncio.gather(
                *(self._probe(transport, base, path, baseline) for path in candidates)
            )
            for finding in results:
                if finding is None:
                    continue
                target.add(finding)
                # Recurse into directory-like hits within the depth budget.
                if (level + 1 < depth
                        and finding.data.get("status") in (200, 301, 302)
                        and not finding.value.rsplit("/", 1)[-1].count(".")):
                    queue.append((finding.value.rstrip("/"), level + 1))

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
