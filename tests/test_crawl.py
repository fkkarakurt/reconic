from types import SimpleNamespace

import pytest

from reconic.config import build_settings
from reconic.core.model import Target
from reconic.modules.crawl import CrawlModule, extract_links


def test_extract_links_and_forms():
    html = """
    <a href="/listproducts.php?cat=1">cat</a>
    <a href="https://other.com/x">off</a>
    <form action="/search.php" method="post">
      <input name="searchFor"><input name="goButton">
    </form>
    <script>var cats = {"Gin":"/catalog?category=Gin&amp;searchTerm="};</script>
    """
    links, forms = extract_links("http://site/", html)
    assert "http://site/listproducts.php?cat=1" in links
    assert forms[0]["action"] == "http://site/search.php"
    assert forms[0]["method"] == "post"
    assert "searchFor" in forms[0]["params"]
    # URL embedded in an inline script is mined too (and &amp; decoded)
    assert "http://site/catalog?category=Gin&searchTerm=" in links


class CrawlFake:
    PAGE = ('<html><a href="/view.php?id=1">v</a>'
            '<form action="/search.php" method="get"><input name="q"></form></html>')

    async def get(self, url, **kw):
        if "web.archive.org" in url:
            return SimpleNamespace(status=200, headers={"content-type": "text/plain"},
                                   text="http://site/old.php?token=9\n")
        return SimpleNamespace(status=200, headers={"content-type": "text/html"},
                               text=self.PAGE)


@pytest.mark.asyncio
async def test_crawl_discovers_params_from_pages_and_wayback():
    t = Target(domain="site", scheme="http")
    await CrawlModule(build_settings("normal")).run(t, CrawlFake())
    endpoints = {f.value for f in t.of_kind("endpoint")}
    params = {f.value for f in t.of_kind("parameter")}
    assert any("view.php?id=1" in e for e in endpoints)
    assert any("search.php" in e for e in endpoints)      # form endpoint
    assert any("old.php?token=9" in e for e in endpoints)  # from wayback
    assert {"id", "q", "token"} <= params
