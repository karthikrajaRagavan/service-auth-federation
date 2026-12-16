"""In-memory RSA signing keys for the simulated identity provider."""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm


@dataclass(frozen=True)
class SigningKey:
    """One RSA key pair and the key id it is published under."""

    kid: str
    private_key: rsa.RSAPrivateKey

    def public_jwk(self) -> dict[str, Any]:
        """Return the public half as a JWK. Private fields are never included."""
        jwk = RSAAlgorithm.to_jwk(self.private_key.public_key(), as_dict=True)
        return {**jwk, "kid": self.kid, "use": "sig", "alg": "RS256"}


class KeyStore:
    """The current signing key plus the one it replaced.

    Keys exist only in process memory. Nothing is written to disk, so every
    start of the identity provider begins with a new key pair.
    """

    def __init__(self) -> None:
        self._keys: list[SigningKey] = []
        self.rotate()

    @property
    def current(self) -> SigningKey:
        """The key that signs new tokens."""
        return self._keys[-1]

    def rotate(self) -> SigningKey:
        """Start signing with a new key and keep publishing the previous one.

        Tokens issued just before a rotation stay verifiable until they expire.
        """
        key = SigningKey(
            kid=secrets.token_hex(8),
            private_key=rsa.generate_private_key(public_exponent=65537, key_size=2048),
        )
        self._keys = [*self._keys[-1:], key]
        return key

    def jwks(self) -> dict[str, Any]:
        """Return the published key set (public keys only)."""
        return {"keys": [key.public_jwk() for key in self._keys]}
