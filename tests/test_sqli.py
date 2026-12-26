from types import SimpleNamespace

import pytest

from reconic.config import build_settings
from reconic.core.model import Finding, Target
from reconic.modules.sqli import (
    SqliModule,
    boolean_verdict,
    quote_diff_verdict,
    sql_error,
)


def test_quote_diff_status_signal():
    # lone quote -> 500, doubled quote -> 200: injection
    assert quote_diff_verdict(200, "ok", 500, "err", 200, "ok") is True
    # everything 200: no signal
    assert quote_diff_verdict(200, "ok", 200, "ok", 200, "ok") is False


def test_quote_diff_body_signal():
    page = "catalog listing of products " * 50
    broken = "stack trace oops " * 10
    assert quote_diff_verdict(200, page, 200, broken, 200, page) is True
    assert quote_diff_verdict(200, page, 200, page, 200, page) is False


class QuoteDiffFake:
    """No DB error string; a lone quote 500s, a doubled quote is fine."""

    async def get(self, url, **kw):
        if "%27%27" in url:            # doubled quote -> query restored
            return SimpleNamespace(status=200, headers={}, text="<html>catalog</html>")
        if "%27" in url:               # a lone quote -> broken query
            return SimpleNamespace(status=500, headers={}, text="Internal Server Error")
        return SimpleNamespace(status=200, headers={}, text="<html>catalog</html>")


@pytest.mark.asyncio
async def test_quote_syntax_sqli_detected():
    t = Target(domain="x", scheme="http")
    t.add(Finding(module="crawl", kind="endpoint",
                  value="http://x/catalog?category=Gin", data={}))
    await SqliModule(build_settings("normal")).run(t, QuoteDiffFake())
    hits = t.of_kind("sql_injection")
    assert len(hits) == 1
    assert hits[0].data.get("method") == "quote-syntax"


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
        if "recx%27" in url:  # the injected quote reaches the query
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


def test_boolean_verdict_logic():
    page = "the product catalog has many items " * 50
    diff = "no results found " * 10
    assert boolean_verdict(page, page, diff) is True      # true==base, false differs
    assert boolean_verdict(page, page, page) is False     # false same as true
    assert boolean_verdict(page, diff, page) is False     # true differs from base


class BooleanSqliFake:
    """No DB errors, but 1=1 returns the catalog and 1=2 returns an empty page."""

    PAGE = "the product catalog has many items " * 50
    EMPTY = "no results found " * 5

    async def get(self, url, **kw):
        if "1%3D2" in url or "1%27%3D%272" in url:   # a false condition (1=2)
            return SimpleNamespace(status=200, headers={}, text=self.EMPTY)
        return SimpleNamespace(status=200, headers={}, text=self.PAGE)


@pytest.mark.asyncio
async def test_boolean_sqli_detected_without_errors():
    t = Target(domain="x", scheme="http")
    t.add(Finding(module="crawl", kind="endpoint",
                  value="http://x/product?productId=1", data={}))
    await SqliModule(build_settings("normal")).run(t, BooleanSqliFake())
    hits = t.of_kind("sql_injection")
    assert len(hits) == 1
    assert hits[0].data.get("method") == "boolean"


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
