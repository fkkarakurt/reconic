"""SQL injection — error-based signal.

The cleanest non-destructive SQLi oracle is the database's own error message: a
single quote appended to a parameter makes a vulnerable query fail, and the
backend leaks a recognisable error string. This module injects one quote per
candidate parameter and reports only when a known SQL error appears that was not
in the untouched baseline — a near-certain signal with very low false positives.
It never sends UNION, stacked, boolean or time-based payloads; nothing is
extracted or modified.
"""

from __future__ import annotations

import asyncio
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from reconic.core.model import Finding, Target
from reconic.core.surface import injectable_urls
from reconic.core.transport import Transport
from reconic.modules import register
from reconic.modules.base import Module

# (signature, database). Specific enough that a match is a real SQL error.
_SQL_ERRORS: list[tuple[str, str]] = [
    ("you have an error in your sql syntax", "MySQL"),
    ("warning: mysql", "MySQL"),
    ("mysql_fetch", "MySQL"),
    ("mysqli_", "MySQL"),
    ("com.mysql.jdbc", "MySQL"),
    ("unclosed quotation mark after the character string", "MSSQL"),
    ("microsoft sql server", "MSSQL"),
    ("microsoft ole db provider for sql server", "MSSQL"),
    ("odbc sql server driver", "MSSQL"),
    ("pg_query", "PostgreSQL"),
    ("postgresql query failed", "PostgreSQL"),
    ("unterminated quoted string at or near", "PostgreSQL"),
    ("psql: error", "PostgreSQL"),
    ("ora-00933", "Oracle"),
    ("ora-01756", "Oracle"),
    ("ora-00921", "Oracle"),
    ("quoted string not properly terminated", "Oracle"),
    ("sqlite3::", "SQLite"),
    ("sqlite_error", "SQLite"),
    ("sqlite3.operationalerror", "SQLite"),
    ("syntax error", "SQLite"),  # only counted with sqlite context below
]
_MAX_URLS = 20
_MAX_PARAMS = 6


def sql_error(text: str) -> str | None:
    """Return the database whose error signature is present, else None."""
    low = text.lower()
    for sig, db in _SQL_ERRORS:
        if sig == "syntax error":
            continue  # too generic on its own
        if sig in low:
            return db
    if "sqlite" in low and "syntax error" in low:
        return "SQLite"
    return None


def _set_param(url: str, name: str, value: str) -> str:
    parts = urlparse(url)
    params = parse_qsl(parts.query, keep_blank_values=True)
    params = [(k, value if k == name else v) for k, v in params]
    return urlunparse(parts._replace(query=urlencode(params)))


@register
class SqliModule(Module):
    name = "sqli"
    description = "Error-based SQL injection signal (non-destructive)"
    order = 71
    needs_transport = True

    async def run(self, target: Target, transport: Transport | None) -> None:
        assert transport is not None
        urls = injectable_urls(target, limit=_MAX_URLS)

        reported: set[str] = set()
        for url in urls:
            await self._test_url(transport, target, url, reported)

    async def _test_url(self, transport, target, url, reported):
        names = [k for k, _ in parse_qsl(urlparse(url).query, keep_blank_values=True)]
        names = names[:_MAX_PARAMS]
        if not names:
            return
        baseline_resp = await transport.get(url)
        baseline = sql_error(getattr(baseline_resp, "text", "") or "") if baseline_resp else None

        async def probe(name):
            resp = await transport.get(_set_param(url, name, "recx'\""))
            db = sql_error(getattr(resp, "text", "") or "") if resp else None
            return name, db

        for name, db in await asyncio.gather(*(probe(n) for n in names)):
            # Only a NEW error (absent from the baseline) counts.
            if db and db != baseline:
                key = f"{url}|{name}"
                if key in reported:
                    continue
                reported.add(key)
                target.add(Finding(
                    module=self.name, kind="sql_injection", value=url,
                    data={"parameter": name, "database": db,
                          "note": f"{db} error triggered by a quote in '{name}' — "
                                  "error-based SQL injection."},
                    severity="high"))
