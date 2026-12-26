from types import SimpleNamespace

import pytest

from reconic.config import build_settings
from reconic.core.model import Finding, Target
from reconic.modules.sqli import SqliModule, sql_error


def test_sql_error_signatures():
    assert sql_error("You have an error in your SQL syntax; check the manual") == "MySQL"
    assert sql_error("Unclosed quotation mark after the character string") == "MSSQL"
    assert sql_error("ORA-00933: SQL command not properly ended") == "Oracle"
    assert sql_error("<html>welcome</html>") is None


def test_sql_error_generic_syntax_needs_sqlite_context():
    assert sql_error("syntax error") is None
    assert sql_error("SQLite error: near syntax error") == "SQLite"


class SqliFake:
    """Vulnerable: a quote in `cat` triggers a MySQL error; baseline is clean."""

    async def get(self, url, **kw):
        if "cat=recx" in url and "%27" in url:  # the injected quote
            return SimpleNamespace(
                status=200, headers={},
                text="Error: You have an error in your SQL syntax near ''")
        return SimpleNamespace(status=200, headers={}, text="<html>products</html>")


@pytest.mark.asyncio
async def test_sqli_detected_on_vulnerable_param():
    t = Target(domain="x", scheme="http")
    t.add(Finding(module="crawl", kind="endpoint",
                  value="http://x/listproducts.php?cat=1", data={}))
    await SqliModule(build_settings("normal")).run(t, SqliFake())
    hits = t.of_kind("sql_injection")
    assert len(hits) == 1
    assert hits[0].data["parameter"] == "cat"
    assert hits[0].data["database"] == "MySQL"


class CleanFake:
    async def get(self, url, **kw):
        return SimpleNamespace(status=200, headers={}, text="<html>ok</html>")


@pytest.mark.asyncio
async def test_no_sqli_on_clean_app():
    t = Target(domain="x", scheme="http")
    t.add(Finding(module="crawl", kind="endpoint", value="http://x/p?id=1", data={}))
    await SqliModule(build_settings("normal")).run(t, CleanFake())
    assert t.of_kind("sql_injection") == []


@pytest.mark.asyncio
async def test_no_false_positive_when_error_in_baseline():
    """If the error is already present without injection, it is not SQLi."""
    class AlwaysErrorFake:
        async def get(self, url, **kw):
            return SimpleNamespace(status=200, headers={},
                                   text="You have an error in your SQL syntax")
    t = Target(domain="x", scheme="http")
    t.add(Finding(module="crawl", kind="endpoint", value="http://x/p?id=1", data={}))
    await SqliModule(build_settings("normal")).run(t, AlwaysErrorFake())
    assert t.of_kind("sql_injection") == []
