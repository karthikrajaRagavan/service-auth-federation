"""Helpers that build good and bad tokens for the tests."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization

from idp.keys import SigningKey

ISSUER = "http://idp.test"
AUDIENCE = "http://api.test"
READER = "report-reader"
WRITER = "billing-worker"


def claims(*, lifetime: int = 300, starts_in: int = 0, **overrides: Any) -> dict[str, Any]:
    """Claims the API accepts, unless shifted in time or overridden."""
    now = int(time.time())
    return {
        "iss": ISSUER,
        "sub": READER,
        "aud": AUDIENCE,
        "iat": now,
        "nbf": now + starts_in,
        "exp": now + lifetime,
        **overrides,
    }


def sign(key: SigningKey, payload: dict[str, Any]) -> str:
    """Sign the way the identity provider does: RS256 with the key id in the header."""
    return jwt.encode(payload, key.private_key, algorithm="RS256", headers={"kid": key.kid})


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def assemble(header: dict[str, Any], payload: dict[str, Any], signature: bytes) -> str:
    """Put a token together by hand, for forgeries a JWT library refuses to produce."""
    return ".".join(
        [b64url(json.dumps(header).encode()), b64url(json.dumps(payload).encode()), b64url(signature)]
    )


def unsigned(key: SigningKey, payload: dict[str, Any]) -> str:
    """A token that declares alg=none and carries no signature."""
    return assemble({"alg": "none", "typ": "JWT", "kid": key.kid}, payload, b"")


def hs256_with_public_key(key: SigningKey, payload: dict[str, Any]) -> str:
    """Key confusion forgery: HMAC the token with the published public key as the secret."""
    public_pem = key.private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    header = {"alg": "HS256", "typ": "JWT", "kid": key.kid}
    signing_input = assemble(header, payload, b"").rsplit(".", 1)[0]
    return f"{signing_input}.{b64url(hmac.new(public_pem, signing_input.encode(), hashlib.sha256).digest())}"


def with_flipped_signature_bit(token: str) -> str:
    """Change one bit of the signature and leave header and payload alone."""
    signing_input, signature = token.rsplit(".", 1)
    raw = bytearray(b64url_decode(signature))
    raw[0] ^= 0x01
    return f"{signing_input}.{b64url(bytes(raw))}"


def with_subject(token: str, subject: str) -> str:
    """Rewrite the subject in the payload and keep the original signature."""
    header, payload, signature = token.split(".")
    edited = {**json.loads(b64url_decode(payload)), "sub": subject}
    return f"{header}.{b64url(json.dumps(edited).encode())}.{signature}"
