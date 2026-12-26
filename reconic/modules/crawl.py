"""Crawler and parameter discovery — the force multiplier for injection tests.

Injection checks are only as good as the parameters they have to test. This
module walks the site like a browser would: it fetches pages, follows in-scope
links, reads every form's action and input names, and keeps every URL that
carries a query string. It also pulls historical URLs from the Wayback Machine,
a keyless way to recover parameters that are no longer linked but still work.

The result is a set of parameterised endpoints (``endpoint`` findings) and named
parameters (``parameter`` findings) that the vulns and inject modules consume, so
they fire against the app's real input surface instead of guessing.
"""

from __future__ import annotations

import asyncio
import re
from urllib.parse import parse_qsl, urljoin, urlparse

from bs4 import BeautifulSoup

from reconic.core.model import Finding, Target
from reconic.core.transport import Transport
from reconic.modules import register
from reconic.modules.base import Module

# Parameterised URLs embedded in page/JS text (not in href/src), e.g. a category
# map in a script: "/catalog?category=Gin&searchTerm=".
_URL_IN_TEXT = re.compile(r"""["'(]((?:https?://[^"'()\s]+|/[^"'()\s]*)\?[^"'()\s]+)["')]""")

_MAX_PAGES = 40
_MAX_DEPTH = 2
_MAX_WAYBACK = 300
_SKIP_EXT = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".css",
             ".woff", ".woff2", ".ttf", ".pdf", ".zip", ".mp4", ".mp3")


def _same_host(url: str, host: str) -> bool:
    try:
        return urlparse(url).netloc == host
    except ValueError:
        return False


def extract_links(base_url: str, html: str) -> tuple[set[str], list[dict]]:
    """Return (absolute links, forms) found in ``html``."""
    soup = BeautifulSoup(html, "html.parser")
    links: set[str] = set()
    for tag, attr in (("a", "href"), ("link", "href"), ("area", "href"),
                      ("iframe", "src"), ("script", "src")):
        for el in soup.find_all(tag):
            val = el.get(attr)
            if val:
                links.add(urljoin(base_url, val))

    # Parameterised URLs embedded in inline scripts / text, resolved to absolute.
    for m in _URL_IN_TEXT.finditer(html):
        raw = m.group(1).replace("&amp;", "&")
        links.add(urljoin(base_url, raw))

    forms: list[dict] = []
    for form in soup.find_all("form"):
        action = urljoin(base_url, form.get("action") or base_url)
        method = (form.get("method") or "get").lower()
        names = [i.get("name") for i in form.find_all(("input", "textarea", "select"))
                 if i.get("name")]
        forms.append({"action": action, "method": method, "params": names})
    return links, forms


@register
class CrawlModule(Module):
    name = "crawl"
    description = "Crawl pages and discover parameters for injection testing"
    order = 62
    needs_transport = True

    async def run(self, target: Target, transport: Transport | None) -> None:
        assert transport is not None
        host = urlparse(target.base_url).netloc

        seeds = {target.base_url}
        seeds.update(f.value for f in target.of_kind("live_host"))
        # Seed from JS-discovered endpoints too — crucial for SPAs, whose routes
        # live in JavaScript, not in the shell HTML. Root-relative paths are
        # resolved against the base so a React app's API routes get crawled.
        for f in target.of_kind("js_endpoint"):
            v = f.value
            if v.startswith("/") and not v.startswith("//"):
                seeds.add(urljoin(target.base_url, v))
            elif v.startswith("http") and _same_host(v, host):
                seeds.add(v)

        endpoints: dict[str, dict] = {}   # url -> {params, method, source}
        params: set[str] = set()
        visited: set[str] = set()

        def record(url: str, method: str, names, source: str):
            qs = dict(parse_qsl(urlparse(url).query, keep_blank_values=True))
            names = list(dict.fromkeys(list(qs.keys()) + list(names or [])))
            if not names:
                return
            endpoints.setdefault(url.split("#")[0],
                                 {"params": names, "method": method, "source": source})
            params.update(names)

        frontier = [u for u in seeds if _same_host(u, host)]
        for _depth in range(_MAX_DEPTH):
            frontier = [u for u in frontier if u not in visited][: _MAX_PAGES - len(visited)]
            if not frontier:
                break
            for u in frontier:
                visited.add(u)
            results = await asyncio.gather(
                *(transport.get(u, follow_redirects=True) for u in frontier)
            )
            next_frontier: set[str] = set()
            for page_url, resp in zip(frontier, results):
                if resp is None or "html" not in (resp.headers.get("content-type", "")):
                    continue
                links, forms = extract_links(page_url, getattr(resp, "text", "") or "")
                for form in forms:
                    if _same_host(form["action"], host):
                        record(form["action"], form["method"], form["params"], "form")
                for link in links:
                    if not _same_host(link, host):
                        continue
                    if any(urlparse(link).path.lower().endswith(e) for e in _SKIP_EXT):
                        continue
                    if urlparse(link).query:
                        record(link, "get", [], "crawl")
                    next_frontier.add(link.split("#")[0])
            frontier = list(next_frontier)

        await self._wayback(transport, host, record)

        for url, meta in endpoints.items():
            target.add(Finding(
                module=self.name, kind="endpoint", value=url,
                data=meta, severity="info"))
        for name in sorted(params):
            target.add(Finding(
                module=self.name, kind="parameter", value=name,
                data={}, severity="info"))

    async def _wayback(self, transport: Transport, host: str, record) -> None:
        url = (f"http://web.archive.org/cdx/search/cdx?url={host}/*"
               "&output=text&fl=original&collapse=urlkey&limit=" + str(_MAX_WAYBACK))
        resp = await transport.get(url)
        if resp is None or resp.status != 200:
            return
        for line in (getattr(resp, "text", "") or "").splitlines():
            line = line.strip()
            if "?" in line and _same_host(line, host):
                if not any(urlparse(line).path.lower().endswith(e) for e in _SKIP_EXT):
                    record(line, "get", [], "wayback")
