from types import SimpleNamespace

import pytest

from reconic.config import build_settings
from reconic.core.model import Finding, Target
from reconic.modules.cloudstore import CloudStoreModule, candidate_names, classify


def test_candidate_names_are_valid_and_scoped():
    names = candidate_names("example.com")
    assert "example" in names
    assert "example-backup" in names
    assert "example-com" in names
    assert all(3 <= len(n) <= 63 for n in names)
    assert len(names) == len(set(names))


def test_classify_public_private_and_absent():
    assert classify(200, "<?xml ...><ListBucketResult>...") == "public"
    assert classify(403, "<Error><Code>AccessDenied</Code>") == "private"
    assert classify(301, "<Error><Code>PermanentRedirect</Code>") == "private"
    assert classify(404, "<Error><Code>NoSuchBucket</Code>") is None


class StoreFake:
    """Serves a public listing for one exact URL, 404 for everything else."""

    def __init__(self, public_url):
        self.public_url = public_url

    async def get(self, url, **kw):
        if url == self.public_url:
            return SimpleNamespace(status=200, text="<ListBucketResult><Key>secret.sql</Key>")
        return SimpleNamespace(status=404, text="<Error><Code>NoSuchBucket</Code></Error>")


@pytest.mark.asyncio
async def test_guessed_public_bucket_reported_medium():
    # A guessed (not referenced) but publicly listable bucket: medium, with an
    # ownership caveat, because the name only matches the target.
    t = Target(domain="example.com")
    url = "https://example.s3.amazonaws.com/"
    await CloudStoreModule(build_settings("normal")).run(t, StoreFake(url))
    hits = [f for f in t.of_kind("cloud_bucket") if f.data["state"] == "public"]
    assert hits and hits[0].severity == "medium"
    assert hits[0].data["bucket"] == "example"
    assert hits[0].data["referenced"] is False


class PrivateGuessFake:
    """Every guessed bucket exists but denies listing (403)."""

    async def get(self, url, **kw):
        return SimpleNamespace(status=403, text="<Error><Code>AccessDenied</Code>")


@pytest.mark.asyncio
async def test_guessed_private_bucket_is_not_reported():
    # Guessed name + listing denied = likely someone else's bucket -> no finding.
    t = Target(domain="example.com")
    await CloudStoreModule(build_settings("normal")).run(t, PrivateGuessFake())
    assert t.of_kind("cloud_bucket") == []


@pytest.mark.asyncio
async def test_bucket_referenced_in_js_is_checked():
    t = Target(domain="example.com")
    t.add(Finding(module="js", kind="js_endpoint",
                  value="https://corp-media.s3.us-east-1.amazonaws.com/logo.png"))
    url = "https://corp-media.s3.amazonaws.com/"
    await CloudStoreModule(build_settings("normal")).run(t, StoreFake(url))
    hits = [f for f in t.of_kind("cloud_bucket") if f.data["bucket"] == "corp-media"]
    assert hits and hits[0].data["referenced"] is True
