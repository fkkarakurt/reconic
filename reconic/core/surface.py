"""Shared injectable-surface helper.

The crawler records endpoints two ways: as URLs that already carry a query
string, and as form actions whose parameter names live in the finding's data
with no query on the URL. Injection modules need concrete, parameterised URLs in
both cases, so this helper normalises them: a form endpoint becomes
``action?param=1&...`` so its parameters can be mutated like any other. Every
injection module draws its targets here, so they all test the same real surface.
"""

from __future__ import annotations

from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from reconic.core.model import Target


def injectable_urls(target: Target, limit: int = 25) -> list[str]:
    """Concrete same-host URLs that carry at least one query parameter.

    Deduplicated by (path, parameter-set) so that many instances of the same
    template — ``product?productId=1..18`` — collapse to one representative and
    do not crowd out other parameters.
    """
    host = urlparse(target.base_url).netloc
    out: list[str] = []
    seen_sig: set[tuple[str, tuple[str, ...]]] = set()

    def add(url: str, params: list[str]) -> None:
        parts = urlparse(url)
        if parts.scheme not in ("http", "https") or parts.netloc != host:
            return
        names = params or [k for k, _ in parse_qsl(parts.query, keep_blank_values=True)]
        if not names:
            return
        sig = (parts.path, tuple(sorted(names)))
        if sig in seen_sig:
            return
        seen_sig.add(sig)
        if parts.query:
            out.append(url.split("#")[0])
        else:
            query = urlencode({p: "1" for p in names})
            out.append(urlunparse(parts._replace(query=query, fragment="")))

    for f in target.of_kind("endpoint"):
        add(f.value, f.data.get("params") or [])

    # JS-discovered endpoints, including root-relative ones (the common case in
    # SPAs): resolve them against the base so their query parameters get tested.
    for f in target.of_kind("js_endpoint"):
        v = f.value
        if "?" not in v or v.startswith("//"):
            continue
        if not v.startswith("http"):           # root-relative or relative path
            v = urljoin(target.base_url, v)
        if v.startswith("http"):
            add(v, [])

    return out[:limit]


def param_names(url: str) -> list[str]:
    return [k for k, _ in parse_qsl(urlparse(url).query, keep_blank_values=True)]
