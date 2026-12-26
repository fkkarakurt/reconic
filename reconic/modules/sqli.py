"""SQL injection — error-based and boolean-based signals.

Two non-destructive oracles, both low false positive:

* **Error-based** — a single quote appended to a parameter makes a vulnerable
  query fail and the backend leaks a recognisable SQL error string that was not
  in the untouched baseline.
* **Boolean-based** — for apps that suppress errors, a true condition
  (``AND 1=1``) leaves the page as the baseline while a false one (``AND 1=2``)
  changes it; the divergence, measured conservatively, reveals the injection.

Neither extracts or modifies data: no UNION, stacked or time-based payloads, and
``1=1`` / reading nothing are side-effect free.
"""

from __future__ import annotations

import difflib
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

# Boolean pairs: a true condition should leave the page as-is, a false one should
# change it. Each is appended to the parameter's original value.
_BOOL_PAIRS = [
    (" AND 1=1", " AND 1=2"),
    ("' AND '1'='1", "' AND '1'='2"),
    ('" AND "1"="1', '" AND "1"="2'),
    (" AND 1=1-- -", " AND 1=2-- -"),
    ("' AND '1'='1'-- -", "' AND '1'='2'-- -"),
]


def _ratio(a: str, b: str) -> float:
    return difflib.SequenceMatcher(None, a, b).quick_ratio()


def quote_diff_verdict(base_status: int, base_body: str,
                       q_status: int, q_body: str,
                       qq_status: int, qq_body: str) -> bool:
    """Odd-vs-even quote test: a single quote breaks the query, a doubled one
    restores it. The most reliable error-suppressed-SQLi oracle.
    """
    # Status signal: the lone quote errors while baseline and the balanced quote
    # are fine — an unbalanced quote reached the SQL parser.
    if base_status < 500 and qq_status < 500 and q_status >= 500:
        return True
    # Body signal: the lone quote diverges from the baseline and the balanced
    # quote matches it again.
    if not (base_body and q_body and qq_body):
        return False
    return (_ratio(base_body, q_body) <= 0.95
            and _ratio(base_body, qq_body) >= 0.98
            and _ratio(q_body, qq_body) <= 0.95)


def boolean_verdict(baseline: str, truth: str, false: str) -> bool:
    """True when the TRUE page matches the baseline and the FALSE page diverges.

    Conservative on purpose: the true/baseline pages must be nearly identical and
    the false page must differ from both, so ordinary dynamic pages do not trip it.
    """
    if not baseline or not truth or not false:
        return False
    return (_ratio(baseline, truth) >= 0.98
            and _ratio(truth, false) <= 0.90
            and _ratio(baseline, false) <= 0.95)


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
    description = "SQL injection: error-based, quote-syntax and boolean-based"
    order = 71
    needs_transport = True

    async def run(self, target: Target, transport: Transport | None) -> None:
        assert transport is not None
        urls = injectable_urls(target, limit=_MAX_URLS)

        reported: set[str] = set()
        for url in urls:
            await self._test_url(transport, target, url, reported)

    async def _test_url(self, transport, target, url, reported):
        names = [k for k, v in parse_qsl(urlparse(url).query, keep_blank_values=True)]
        names = names[:_MAX_PARAMS]
        if not names:
            return
        base_resp = await transport.get(url)
        base_body = getattr(base_resp, "text", "") or "" if base_resp else ""
        base_status = getattr(base_resp, "status", 0) if base_resp else 0
        base_err = sql_error(base_body)
        orig = dict(parse_qsl(urlparse(url).query, keep_blank_values=True))

        for name in names:
            key = f"{url}|{name}"
            if key in reported:
                continue
            value = orig.get(name, "1")
            # 1) Error-based: a quote introduces a new DB error string.
            err_resp = await transport.get(_set_param(url, name, value + "recx'\""))
            db = sql_error(getattr(err_resp, "text", "") or "") if err_resp else None
            if db and db != base_err:
                reported.add(key)
                self._report(target, url, name, "high",
                             f"{db} error triggered by a quote in '{name}' — "
                             "error-based SQL injection.", {"database": db})
                continue
            # 2) Quote-syntax differential: a lone quote breaks the query, a
            #    doubled quote restores it. Catches error-suppressed SQLi.
            if base_resp and await self._quote_diff(
                    transport, url, name, value, base_status, base_body):
                reported.add(key)
                self._report(target, url, name, "high",
                             f"A single quote in '{name}' breaks the response and a "
                             "doubled quote restores it — SQL injection.",
                             {"method": "quote-syntax"})
                continue
            # 3) Boolean-based: TRUE page matches baseline, FALSE page diverges.
            if base_body and await self._boolean(transport, url, name, value, base_body):
                reported.add(key)
                self._report(target, url, name, "high",
                             f"Boolean condition in '{name}' changes the response "
                             "(1=1 vs 1=2) — SQL injection.", {"method": "boolean"})

    async def _quote_diff(self, transport, url, name, value, base_status, base_body) -> bool:
        q = await transport.get(_set_param(url, name, value + "'"))
        qq = await transport.get(_set_param(url, name, value + "''"))
        if q is None or qq is None:
            return False
        return quote_diff_verdict(
            base_status, base_body,
            getattr(q, "status", 0), getattr(q, "text", "") or "",
            getattr(qq, "status", 0), getattr(qq, "text", "") or "")

    async def _boolean(self, transport, url, name, value, base_body) -> bool:
        for true_suffix, false_suffix in _BOOL_PAIRS:
            t_resp = await transport.get(_set_param(url, name, value + true_suffix))
            f_resp = await transport.get(_set_param(url, name, value + false_suffix))
            if t_resp is None or f_resp is None:
                continue
            if boolean_verdict(base_body, getattr(t_resp, "text", "") or "",
                               getattr(f_resp, "text", "") or ""):
                return True
        return False

    def _report(self, target, url, name, severity, note, extra):
        target.add(Finding(
            module=self.name, kind="sql_injection", value=url,
            data={"parameter": name, "note": note, **extra},
            severity=severity))
