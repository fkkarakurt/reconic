from __future__ import annotations

import base64
import hashlib
import hmac
import json

import pytest

from reconic.config import build_settings
from reconic.core.model import Finding, Target
from reconic.modules.jwt import JwtModule, crack_hmac, decode_segments


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _make(alg: str, payload: dict, secret: str | None) -> str:
    h = _b64(json.dumps({"alg": alg, "typ": "JWT"}).encode())
    p = _b64(json.dumps(payload).encode())
    if alg == "none" or secret is None:
        return f"{h}.{p}."
    fn = {"HS256": hashlib.sha256}[alg]
    sig = _b64(hmac.new(secret.encode(), f"{h}.{p}".encode(), fn).digest())
    return f"{h}.{p}.{sig}"


WEAK = _make("HS256", {"user": "admin", "role": "admin"}, "secret")
STRONG = _make("HS256", {"user": "bob"}, "f8e7d6c5b4a3-very-long-random-72a9c3e1")
NONE = _make("none", {"user": "admin"}, None)


def test_decode_segments():
    h, p = decode_segments(WEAK)
    assert h["alg"] == "HS256" and p["role"] == "admin"
    assert decode_segments("not.a.jwt") is None


def test_crack_hmac():
    assert crack_hmac(WEAK, ["nope", "secret"]) == "secret"
    assert crack_hmac(STRONG, ["secret", "password"]) is None


@pytest.mark.asyncio
async def test_weak_secret_is_critical():
    t = Target(domain="x", scheme="https")
    t.add(Finding(module="js", kind="secret", value=f"jwt: {WEAK}",
                  data={"type": "jwt", "secret": WEAK}))
    await JwtModule(build_settings("normal")).run(t, None)
    w = t.of_kind("jwt_weakness")
    assert len(w) == 1 and w[0].severity == "critical"
    assert w[0].data["secret"] == "secret"


@pytest.mark.asyncio
async def test_alg_none_is_high():
    t = Target(domain="x", scheme="https")
    t.add(Finding(module="hdr", kind="http_header", value=f"Set-Cookie: jwt={NONE}",
                  data={}))
    await JwtModule(build_settings("normal")).run(t, None)
    w = t.of_kind("jwt_weakness")
    assert len(w) == 1 and w[0].severity == "high"
    assert w[0].data["issue"] == "alg:none"


@pytest.mark.asyncio
async def test_strong_token_only_informational():
    t = Target(domain="x", scheme="https")
    t.add(Finding(module="js", kind="js_file", value=f"var t='{STRONG}'", data={}))
    await JwtModule(build_settings("normal")).run(t, None)
    assert t.of_kind("jwt_weakness") == []
    # STRONG has no exp claim -> informational note, not a weakness
    assert t.of_kind("jwt_info")


@pytest.mark.asyncio
async def test_no_tokens_no_findings():
    t = Target(domain="x", scheme="https")
    t.add(Finding(module="hdr", kind="http_header", value="Server: nginx", data={}))
    await JwtModule(build_settings("normal")).run(t, None)
    assert t.of_kind("jwt_weakness") == [] and t.of_kind("jwt_info") == []
