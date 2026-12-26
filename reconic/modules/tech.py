"""Technology fingerprinting and CVE correlation.

Replaces the abandoned Wappalyzer dependency with a small, self-contained
fingerprint engine driven by response headers, cookies, meta generators and
tell-tale body markers. Where a version is exposed it is captured, because a
versioned technology is what makes CVE correlation actionable: each identified
stack is paired with an NVD lookup (keyed by name and version when known) so the
operator goes straight from "runs X 1.2" to its known vulnerabilities.
"""

from __future__ import annotations

import re
from urllib.parse import quote

from reconic.core.model import Finding, Target
from reconic.core.transport import Transport
from reconic.modules import register
from reconic.modules.base import Module

# Each rule: (technology, where, pattern). ``where`` selects the haystack;
# an optional capture group 1 is treated as the version.
_RULES: list[tuple[str, str, str]] = [
    # --- server / proxy ---
    ("nginx", "header:server", r"nginx(?:/([\d.]+))?"),
    ("Apache", "header:server", r"apache(?:/([\d.]+))?"),
    ("Microsoft-IIS", "header:server", r"microsoft-iis(?:/([\d.]+))?"),
    ("LiteSpeed", "header:server", r"litespeed"),
    ("OpenResty", "header:server", r"openresty(?:/([\d.]+))?"),
    # --- languages / frameworks ---
    ("PHP", "header:x-powered-by", r"php(?:/([\d.]+))?"),
    ("ASP.NET", "header:x-powered-by", r"asp\.net"),
    ("ASP.NET", "header:x-aspnet-version", r"([\d.]+)"),
    ("Express", "header:x-powered-by", r"express"),
    ("PHP", "cookie", r"phpsessid"),
    ("Java", "cookie", r"jsessionid"),
    ("Laravel", "cookie", r"laravel_session"),
    ("Django", "cookie", r"(?:csrftoken|django)"),
    ("Flask", "cookie", r"\bsession\b.*flask"),
    ("Ruby on Rails", "cookie", r"_rails|_session_id"),
    # --- CMS ---
    ("WordPress", "body", r"/wp-content/|/wp-includes/"),
    ("WordPress", "meta-generator", r"wordpress\s*([\d.]+)?"),
    ("Drupal", "body", r"drupal\.settings|/sites/default/files"),
    ("Drupal", "meta-generator", r"drupal\s*([\d.]+)?"),
    ("Joomla", "meta-generator", r"joomla!?\s*([\d.]+)?"),
    ("Magento", "body", r"/static/version\d+|mage/cookies"),
    ("Shopify", "header:x-shopid", r".+"),
    # --- JS frameworks / libraries ---
    ("React", "body", r"data-reactroot|react(?:\.production)?\.min\.js"),
    ("Vue.js", "body", r"vue(?:\.runtime)?(?:\.min)?\.js|data-v-[0-9a-f]{8}"),
    ("Angular", "body", r"ng-version=\"([\d.]+)\"|angular(?:\.min)?\.js"),
    ("jQuery", "body", r"jquery[.-]([\d.]+)(?:\.min)?\.js"),
    ("Next.js", "body", r"/_next/static/"),
    ("Nuxt.js", "body", r"__nuxt|/_nuxt/"),
    # --- CDN / infra markers ---
    ("Cloudflare", "header:server", r"cloudflare"),
    ("Varnish", "header:via", r"varnish"),
]


@register
class TechModule(Module):
    name = "tech"
    description = "Fingerprint technologies and link known CVEs"
    order = 45
    needs_transport = True

    async def run(self, target: Target, transport: Transport | None) -> None:
        assert transport is not None
        resp = await transport.get(target.base_url)
        if resp is None:
            return

        headers = {k.lower(): v for k, v in resp.headers.items()}
        cookie_blob = headers.get("set-cookie", "").lower()
        body = resp.text
        generator = ""
        m = re.search(
            r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)',
            body, re.IGNORECASE,
        )
        if m:
            generator = m.group(1).lower()

        found: dict[str, str | None] = {}  # tech -> version (or None)
        for tech, where, pattern in _RULES:
            haystack = self._haystack(where, headers, cookie_blob, body, generator)
            if haystack is None:
                continue
            match = re.search(pattern, haystack, re.IGNORECASE)
            if not match:
                continue
            version = match.group(1) if match.groups() else None
            # Keep the most specific (versioned) hit per technology.
            if tech not in found or (version and not found[tech]):
                found[tech] = version

        for tech, version in sorted(found.items()):
            data = {"version": version} if version else {}
            label = f"{tech} {version}" if version else tech
            target.add(
                Finding(module=self.name, kind="technology", value=label, data=data)
            )
            target.add(
                Finding(
                    module=self.name,
                    kind="cve_reference",
                    value=self._nvd_link(tech, version),
                    data={"technology": tech, "version": version or ""},
                    severity="info",
                )
            )

    @staticmethod
    def _haystack(where, headers, cookie_blob, body, generator) -> str | None:
        if where == "body":
            return body
        if where == "cookie":
            return cookie_blob
        if where == "meta-generator":
            return generator
        if where.startswith("header:"):
            return headers.get(where.split(":", 1)[1])
        return None

    @staticmethod
    def _nvd_link(tech: str, version: str | None) -> str:
        query = f"{tech} {version}".strip() if version else tech
        return (
            "https://nvd.nist.gov/vuln/search/results?form_type=Basic"
            f"&query={quote(query)}&search_type=all"
        )
