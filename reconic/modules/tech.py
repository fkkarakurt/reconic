"""Technology fingerprinting and CVE correlation.

Replaces the abandoned Wappalyzer dependency with a small, self-contained
fingerprint engine driven by response headers, cookies, meta generators and
tell-tale body markers. Where a version is exposed it is captured, because a
versioned technology is what makes CVE correlation actionable: each identified
stack is paired with an NVD lookup (keyed by name and version when known) so the
operator goes straight from "runs X 1.2" to its known vulnerabilities.
"""

from __future__ import annotations

import asyncio
import json
import re
from urllib.parse import quote

from reconic.core.model import Finding, Target
from reconic.core.transport import Transport
from reconic.modules import register
from reconic.modules.base import Module

# NVD live-lookup pacing (keyless limit is ~5 requests / 30s).
_MAX_CVE_QUERIES = 6
_NVD_THROTTLE = 6.5


def _severity_from_cvss(base_severity: str | None, score: float | None) -> str:
    """Map an NVD CVSS severity/score onto Reconic's severity scale."""
    if base_severity:
        name = base_severity.upper()
        if name == "CRITICAL":
            return "critical"
        if name == "HIGH":
            return "high"
        if name == "MEDIUM":
            return "medium"
        if name == "LOW":
            return "low"
    if isinstance(score, (int, float)):
        if score >= 9.0:
            return "critical"
        if score >= 7.0:
            return "high"
        if score >= 4.0:
            return "medium"
        if score > 0:
            return "low"
    return "info"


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
    ("Astro", "body", r"/_astro/"),
    ("Gatsby", "body", r"/___gatsby|/page-data/"),
    ("Hugo", "meta-generator", r"hugo\s*([\d.]+)?"),
    ("Eleventy", "meta-generator", r"eleventy\s*v?([\d.]+)?"),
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

        if self.settings.cve_lookup:
            await self._live_cves(transport, target, found)

    async def _live_cves(
        self, transport: Transport, target: Target, found: dict[str, str | None]
    ) -> None:
        """Query NVD for CVEs of versioned technologies (keyless, so throttled)."""
        versioned = [(t, v) for t, v in sorted(found.items()) if v][:_MAX_CVE_QUERIES]
        for i, (tech, version) in enumerate(versioned):
            if i:  # NVD allows ~5 requests / 30s without a key
                await asyncio.sleep(_NVD_THROTTLE)
            url = (
                "https://services.nvd.nist.gov/rest/json/cves/2.0"
                f"?keywordSearch={quote(f'{tech} {version}')}&resultsPerPage=5"
            )
            resp = await transport.get(url, timeout=30.0)
            if resp is None or resp.status != 200:
                continue
            for cve in self.parse_nvd(resp.text):
                target.add(
                    Finding(
                        module=self.name,
                        kind="cve",
                        value=cve["id"],
                        data={"technology": f"{tech} {version}",
                              "cvss": cve["score"]},
                        severity=cve["severity"],
                    )
                )

    @staticmethod
    def parse_nvd(json_text: str) -> list[dict]:
        """Extract (id, score, severity) from an NVD 2.0 API response."""
        try:
            data = json.loads(json_text)
        except ValueError:
            return []
        out: list[dict] = []
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            cve_id = cve.get("id")
            if not cve_id:
                continue
            metrics = cve.get("metrics", {})
            score, severity = None, "info"
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                entries = metrics.get(key)
                if entries:
                    cvss = entries[0].get("cvssData", {})
                    score = cvss.get("baseScore")
                    severity = _severity_from_cvss(
                        cvss.get("baseSeverity"), score
                    )
                    break
            out.append({"id": cve_id, "score": score, "severity": severity})
        return out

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
