"""Bearer token verification. No web framework code in this module."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

from api.config import Settings
from api.jwks import JwksCache, JwksError

ALGORITHM = "RS256"
REQUIRED_CLAIMS = ["iss", "sub", "aud", "iat", "exp"]

_JWT_ERROR_REASONS: tuple[tuple[type[jwt.InvalidTokenError], str], ...] = (
    (jwt.ExpiredSignatureError, "expired"),
    (jwt.ImmatureSignatureError, "not_yet_valid"),
    (jwt.InvalidAudienceError, "bad_audience"),
    (jwt.MissingRequiredClaimError, "missing_claim"),
    (jwt.InvalidSignatureError, "bad_signature"),
)


@dataclass(frozen=True)
class Identity:
    """A caller whose token passed every check."""

    issuer: str
    subject: str
    role: str


class AuthError(Exception):
    """A request that must be refused, with the HTTP status and a short reason code."""

    def __init__(self, status: int, reason: str) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason


class TokenVerifier:
    """Turns a bearer token into an Identity or raises AuthError."""

    def __init__(self, settings: Settings, jwks: JwksCache) -> None:
        self._settings = settings
        self._jwks = jwks

    def verify(self, token: str | None) -> Identity:
        """Run every check. Nothing read before the signature check is trusted."""
        if not token:
            raise AuthError(401, "missing_token")
        issuer, kid = _read_unverified_issuer_and_kid(token)

        # The allow list comes first, so keys are never fetched from a URL a token chose.
        subjects = self._settings.trust_policy.get(issuer)
        if subjects is None:
            raise AuthError(401, "untrusted_issuer")

        try:
            key = self._jwks.get_key(issuer, kid)
        except JwksError as err:
            raise AuthError(503, "issuer_unavailable") from err
        if key is None:
            raise AuthError(401, "unknown_key")

        subject = self._verified_claims(token, key, issuer)["sub"]
        role = subjects.get(subject)
        if role is None:
            raise AuthError(403, "subject_not_allowed")
        return Identity(issuer=issuer, subject=subject, role=role)

    def _verified_claims(self, token: str, key: RSAPublicKey, issuer: str) -> dict[str, Any]:
        """Check signature, algorithm, issuer, audience and time claims."""
        try:
            return jwt.decode(
                token,
                key,
                algorithms=[ALGORITHM],
                issuer=issuer,
                audience=self._settings.audience,
                leeway=self._settings.leeway_seconds,
                options={"require": REQUIRED_CLAIMS, "strict_aud": True},
            )
        except jwt.InvalidTokenError as err:
            reason = next(
                (reason for kind, reason in _JWT_ERROR_REASONS if isinstance(err, kind)),
                "malformed",
            )
            raise AuthError(401, reason) from err


def _read_unverified_issuer_and_kid(token: str) -> tuple[str, str]:
    """Read the two fields needed to pick a verification key.

    Both values are untrusted here. They only select which trusted key to try.
    """
    try:
        header = jwt.get_unverified_header(token)
        if header.get("alg") != ALGORITHM:
            raise AuthError(401, "bad_algorithm")
        claims = jwt.decode(token, options={"verify_signature": False})
    except jwt.InvalidTokenError as err:
        raise AuthError(401, "malformed") from err
    issuer, kid = claims.get("iss"), header.get("kid")
    if not isinstance(issuer, str) or not isinstance(kid, str):
        raise AuthError(401, "malformed")
    return issuer, kid
