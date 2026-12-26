"""JSON Web Token weaknesses — analysed entirely offline.

Every token the scan has already seen (in JavaScript, cookies, headers or
response bodies) is inspected here without sending anything: the oracle is local
computation, so there is no way for it to harm a target. Two findings carry real
weight for a report:

* **Forgeable signature** — if an ``HS*`` token is signed with a secret from a
  short list of well-known defaults, the secret is recovered locally, which means
  an attacker can mint tokens (often as another user or an admin). Confirmed
  because the recomputed signature matches.
* **``alg: none``** — a token advertising no signature; servers that honour it
  accept forged tokens.

Weaker informational notes (no expiry, sensitive claims) round out the picture.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re

from reconic.core.model import Finding, Target
from reconic.core.transport import Transport
from reconic.modules import register
from reconic.modules.base import Module

_JWT_RE = re.compile(
    # header.payload.signature; signature may be empty (alg:none tokens).
    r"eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*")

# Well-known default/example HMAC secrets. Cracking is local HMAC only.
_COMMON_SECRETS = [
    "secret", "secretkey", "secret_key", "password", "changeme", "admin",
    "jwt", "jwtsecret", "jwt_secret", "jwtSecret", "token", "key", "private",
    "your-256-bit-secret", "your_jwt_secret", "my-secret", "mysecret",
    "supersecret", "super_secret", "s3cr3t", "test", "testing", "dev",
    "development", "qwerty", "123456", "0000", "null", "undefined", "default",
    "example", "demo", "shhhh", "topsecret", "hello", "root", "secret123",
    "P@ssw0rd", "letmein", "iloveyou",
]
_HASHES = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
_SENSITIVE_CLAIMS = ("role", "roles", "admin", "is_admin", "isAdmin", "scope",
                     "scopes", "email", "user", "username", "uid", "permissions")


def _b64url_decode(part: str) -> bytes:
    pad = "=" * (-len(part) % 4)
    return base64.urlsafe_b64decode(part + pad)


def decode_segments(token: str) -> tuple[dict, dict] | None:
    """Return (header, payload) dicts, or None if the token does not decode."""
    try:
        h_b64, p_b64, _ = token.split(".")
        header = json.loads(_b64url_decode(h_b64))
        payload = json.loads(_b64url_decode(p_b64))
        if isinstance(header, dict) and isinstance(payload, dict):
            return header, payload
    except Exception:
        return None
    return None


def crack_hmac(token: str, secrets: list[str]) -> str | None:
    """Recover an HS* signing secret from the list, locally; None if none match."""
    try:
        h_b64, p_b64, sig_b64 = token.split(".")
    except ValueError:
        return None
    header = decode_segments(token)
    if not header:
        return None
    alg = header[0].get("alg", "")
    hashfn = _HASHES.get(alg)
    if hashfn is None:
        return None
    signing_input = f"{h_b64}.{p_b64}".encode()
    try:
        want = _b64url_decode(sig_b64)
    except Exception:
        return None
    for secret in secrets:
        mac = hmac.new(secret.encode(), signing_input, hashfn).digest()
        if hmac.compare_digest(mac, want):
            return secret
    return None


@register
class JwtModule(Module):
    name = "jwt"
    description = "JWT weaknesses: forgeable secrets and alg:none (offline)"
    order = 96
    needs_transport = False

    async def run(self, target: Target, transport: Transport | None) -> None:
        # Collect every token the scan has already observed, from any finding.
        tokens: set[str] = set()
        for f in target.findings:
            blob = f.value or ""
            for v in f.data.values():
                if isinstance(v, str):
                    blob += " " + v
            tokens.update(_JWT_RE.findall(blob))

        seen: set[str] = set()
        for token in tokens:
            parts = decode_segments(token)
            if not parts or token in seen:
                continue
            seen.add(token)
            header, payload = parts
            alg = str(header.get("alg", "")).lower()
            short = token[:24] + "…"

            if alg == "none":
                target.add(Finding(
                    module=self.name, kind="jwt_weakness", value=short,
                    data={"issue": "alg:none", "note": "Token advertises no "
                          "signature; a server that honours it accepts forgeries."},
                    severity="high"))
                continue

            secret = crack_hmac(token, _COMMON_SECRETS)
            if secret is not None:
                target.add(Finding(
                    module=self.name, kind="jwt_weakness", value=short,
                    data={"issue": "weak_secret", "secret": secret,
                          "note": f"Signing secret recovered ('{secret}') — tokens "
                                  "can be forged, often as another user or admin."},
                    severity="critical"))
                continue

            claims = [c for c in _SENSITIVE_CLAIMS if c in payload]
            if claims or "exp" not in payload:
                note = []
                if "exp" not in payload:
                    note.append("no expiry (exp) claim")
                if claims:
                    note.append("exposes " + ", ".join(claims))
                target.add(Finding(
                    module=self.name, kind="jwt_info", value=short,
                    data={"issue": "disclosure", "note": "; ".join(note)},
                    severity="info"))
