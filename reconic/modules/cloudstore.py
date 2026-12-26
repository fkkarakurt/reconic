"""Cloud storage exposure — the surface a WAF never covers.

Object storage lives outside the WAF: a public S3/GCS bucket is readable
directly however hardened the main application is, and sloppy deployments leave
them wide open. This module finds buckets two ways — names guessed from the
target, and bucket URLs already referenced in the site's own JavaScript — then
checks, read-only, whether each is publicly listable. It never writes, deletes
or uploads; it issues GETs only.
"""

from __future__ import annotations

import asyncio
import re

from reconic.core.model import Finding, Target
from reconic.core.transport import Transport
from reconic.modules import register
from reconic.modules.base import Module

# Name fragments appended to the target's tokens to guess bucket names.
_SUFFIXES = [
    "", "-dev", "-development", "-staging", "-stage", "-prod", "-production",
    "-test", "-qa", "-backup", "-backups", "-assets", "-static", "-media",
    "-uploads", "-upload", "-data", "-logs", "-files", "-public", "-private",
    "-cdn", "-images", "-img", "-bucket", "-s3", "-storage", "-archive",
]
_MAX_CANDIDATES = 60

# Bucket references embedded in already-collected JS/HTML (any provider).
_REF_PATTERNS = [
    re.compile(r"([a-z0-9][a-z0-9.\-]{1,61})\.s3[.-][a-z0-9.\-]*amazonaws\.com"),
    re.compile(r"s3[.-][a-z0-9.\-]*amazonaws\.com/([a-z0-9][a-z0-9.\-]{1,61})"),
    re.compile(r"storage\.googleapis\.com/([a-z0-9][a-z0-9._\-]{1,61})"),
    re.compile(r"([a-z0-9][a-z0-9\-]{1,61})\.storage\.googleapis\.com"),
    re.compile(r"([a-z0-9][a-z0-9\-]{1,61})\.blob\.core\.windows\.net"),
]

_LISTING = "<ListBucketResult"


def candidate_names(domain: str) -> list[str]:
    """Guess plausible bucket names from a domain."""
    label = domain.split(".")[0]
    # Deterministic, deduped base order so truncation is stable.
    bases: list[str] = []
    for base in (label, domain.replace(".", "-"), domain.replace(".", "")):
        if base and base not in bases:
            bases.append(base)

    names: list[str] = []
    seen: set[str] = set()
    for suffix in _SUFFIXES:          # suffix "" first -> bare names ranked high
        for base in bases:
            name = f"{base}{suffix}"
            # S3 bucket naming: 3-63 chars, lowercase/digits/hyphens/dots.
            if 3 <= len(name) <= 63 and name not in seen:
                seen.add(name)
                names.append(name)
    return names[:_MAX_CANDIDATES]


def classify(status: int, body: str) -> str | None:
    """Map an S3/GCS GET response to a verdict, or None if the bucket is absent."""
    head = body[:4096]
    if status == 200 and _LISTING in head:
        return "public"            # publicly listable — contents exposed
    if status in (403,) or (status == 200 and "AccessDenied" in head):
        return "private"           # exists, listing denied
    if status in (301, 307) or "PermanentRedirect" in head:
        return "private"           # exists in another region
    return None                    # NoSuchBucket / 404 / unrelated


@register
class CloudStoreModule(Module):
    name = "cloudstore"
    description = "Discover exposed S3/GCS cloud storage buckets (read-only)"
    order = 66
    needs_transport = True

    async def run(self, target: Target, transport: Transport | None) -> None:
        assert transport is not None

        referenced = self._referenced_buckets(target)
        guessed = {n: None for n in candidate_names(target.domain)}
        # name -> provider hint ("aws"/"gcs"/None for "try both")
        names: dict[str, str | None] = {**guessed, **referenced}

        async def probe(name: str, provider: str | None):
            checks = []
            if provider in (None, "aws"):
                checks.append(("S3", f"https://{name}.s3.amazonaws.com/"))
            if provider in (None, "gcs"):
                checks.append(("GCS", f"https://storage.googleapis.com/{name}"))
            for store, url in checks:
                resp = await transport.get(url, follow_redirects=False)
                if resp is None:
                    continue
                verdict = classify(resp.status, getattr(resp, "text", "") or "")
                if verdict:
                    return name, store, url, verdict, name in referenced
            return None

        results = await asyncio.gather(*(probe(n, p) for n, p in names.items()))
        for res in results:
            if not res:
                continue
            name, store, url, verdict, was_referenced = res
            # A guessed name that merely *exists* (listing denied) is not reliably
            # the target's — common names collide with unrelated owners — so only
            # report a guessed bucket when it is publicly listable. Buckets the
            # site itself references are certainly the target's, reported either way.
            if was_referenced:
                severity = "high" if verdict == "public" else "low"
                note = (f"Publicly listable {store} bucket referenced by the site "
                        "— contents are exposed." if verdict == "public"
                        else f"{store} bucket referenced by the site (listing denied).")
            elif verdict == "public":
                severity = "medium"
                note = (f"Publicly listable {store} bucket matching the target's "
                        "name — verify ownership, then review contents.")
            else:
                continue  # guessed + private: too weak, skip to avoid misattribution
            target.add(Finding(
                module=self.name, kind="cloud_bucket", value=url,
                data={"bucket": name, "store": store, "state": verdict,
                      "referenced": was_referenced, "note": note},
                severity=severity,
            ))

    def _referenced_buckets(self, target: Target) -> dict[str, str | None]:
        """Bucket names mentioned in collected JS files / endpoints."""
        provider_of = {0: "aws", 1: "aws", 2: "gcs", 3: "gcs", 4: "azure"}
        found: dict[str, str | None] = {}
        haystack = [f.value for f in target.of_kind("js_endpoint")]
        haystack += [f.value for f in target.of_kind("js_file")]
        for text in haystack:
            low = text.lower()
            for idx, pat in enumerate(_REF_PATTERNS):
                for m in pat.finditer(low):
                    name = m.group(1)
                    provider = provider_of[idx]
                    # Azure is recorded as a reference only (no list check here).
                    if provider != "azure":
                        found[name] = provider
        return found
