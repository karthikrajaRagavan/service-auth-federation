"""Simulated OIDC identity provider.

It stands in for the identity provider of an external cloud. A real provider
only issues a token to a workload whose identity the platform has attested.
This one issues a token for any name it is asked for, so it is a test double
and must never listen on anything but localhost.
"""

from __future__ import annotations

import os
import time
import uuid
from typing import Any

import jwt
from fastapi import FastAPI
from pydantic import BaseModel, Field

from idp.keys import KeyStore, SigningKey

ALGORITHM = "RS256"


class TokenRequest(BaseModel):
    """Which workload the token is for and which service it is meant for."""

    subject: str = Field(min_length=1, max_length=200)
    audience: str = Field(min_length=1, max_length=500)


class TokenResponse(BaseModel):
    """A signed token and its lifetime in seconds."""

    access_token: str
    token_type: str = "Bearer"
    expires_in: int


def issue_token(key: SigningKey, issuer: str, subject: str, audience: str, ttl_seconds: int) -> str:
    """Sign a short-lived RS256 token for one subject and one audience."""
    now = int(time.time())
    claims = {
        "iss": issuer,
        "sub": subject,
        "aud": audience,
        "iat": now,
        "nbf": now,
        "exp": now + ttl_seconds,
        "jti": uuid.uuid4().hex,
    }
    return jwt.encode(claims, key.private_key, algorithm=ALGORITHM, headers={"kid": key.kid})


def create_app(
    issuer: str | None = None,
    keys: KeyStore | None = None,
    ttl_seconds: int | None = None,
) -> FastAPI:
    """Build the identity provider. Unset arguments fall back to environment variables."""
    issuer = issuer or os.environ.get("IDP_ISSUER", "http://127.0.0.1:9000")
    keys = keys or KeyStore()
    ttl = ttl_seconds or int(os.environ.get("IDP_TOKEN_TTL_SECONDS", "300"))
    app = FastAPI(title="Simulated OIDC identity provider")

    @app.get("/.well-known/openid-configuration")
    def discovery() -> dict[str, Any]:
        """OIDC discovery document: where the keys are and what to expect in tokens."""
        return {
            "issuer": issuer,
            "jwks_uri": f"{issuer}/jwks.json",
            "token_endpoint": f"{issuer}/token",
            "id_token_signing_alg_values_supported": [ALGORITHM],
            "subject_types_supported": ["public"],
            "response_types_supported": ["id_token"],
        }

    @app.get("/jwks.json")
    def jwks() -> dict[str, Any]:
        """Public keys that verify tokens from this issuer."""
        return keys.jwks()

    @app.post("/token")
    def token(request: TokenRequest) -> TokenResponse:
        """Issue a token for the named workload. No caller check: simulation only."""
        signed = issue_token(keys.current, issuer, request.subject, request.audience, ttl)
        return TokenResponse(access_token=signed, expires_in=ttl)

    @app.post("/rotate")
    def rotate() -> dict[str, str]:
        """Switch to a new signing key. No caller check: simulation only."""
        return {"kid": keys.rotate().kid}

    return app
