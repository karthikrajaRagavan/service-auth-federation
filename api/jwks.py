"""Cache of issuer signing keys, loaded through OIDC discovery."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

FetchJson = Callable[[str], dict[str, Any]]


class JwksError(Exception):
    """The issuer's keys could not be loaded."""


def http_fetch_json(url: str) -> dict[str, Any]:
    """GET a JSON document over HTTP."""
    response = httpx.get(url, timeout=5.0)
    response.raise_for_status()
    return response.json()


@dataclass(frozen=True)
class _KeySet:
    keys: dict[str, RSAPublicKey]
    fetched_at: float


class JwksCache:
    """Public keys per issuer, refreshed when an unknown key id shows up.

    The key id in a token is attacker controlled, so refreshes are rate
    limited per issuer: a flood of made-up key ids costs at most one fetch per
    min_refresh_seconds. A key set older than max_age_seconds is not used, so
    a key the issuer has withdrawn stops being accepted.

    Callers must only pass issuers they already trust. This class fetches
    whatever URL the issuer name leads to.
    """

    def __init__(
        self,
        fetch_json: FetchJson = http_fetch_json,
        min_refresh_seconds: float = 10.0,
        max_age_seconds: float = 3600.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._fetch_json = fetch_json
        self._min_refresh = min_refresh_seconds
        self._max_age = max_age_seconds
        self._clock = clock
        self._key_sets: dict[str, _KeySet] = {}
        self._attempted_at: dict[str, float] = {}
        self._lock = threading.Lock()

    def get_key(self, issuer: str, kid: str) -> RSAPublicKey | None:
        """Return the issuer's key with this id, or None if the issuer has no such key."""
        key = self._cached(issuer, kid)
        if key is not None:
            return key
        with self._lock:
            key = self._cached(issuer, kid)  # another thread may have refreshed meanwhile
            if key is not None:
                return key
            now = self._clock()
            if now - self._attempted_at.get(issuer, float("-inf")) < self._min_refresh:
                return None
            self._attempted_at[issuer] = now
            self._key_sets[issuer] = _KeySet(self._load(issuer), now)
            return self._key_sets[issuer].keys.get(kid)

    def _cached(self, issuer: str, kid: str) -> RSAPublicKey | None:
        key_set = self._key_sets.get(issuer)
        if key_set is None or self._clock() - key_set.fetched_at >= self._max_age:
            return None
        return key_set.keys.get(kid)

    def _load(self, issuer: str) -> dict[str, RSAPublicKey]:
        """Read the discovery document, then the key set it points to."""
        config = self._get(f"{issuer.rstrip('/')}/.well-known/openid-configuration")
        jwks_uri = config.get("jwks_uri")
        if config.get("issuer") != issuer or not isinstance(jwks_uri, str):
            raise JwksError(f"discovery document does not describe {issuer}")
        try:
            return {
                jwk["kid"]: jwt.PyJWK(jwk, algorithm="RS256").key
                for jwk in self._get(jwks_uri).get("keys", [])
                if isinstance(jwk, dict)
                and jwk.get("kty") == "RSA"
                and jwk.get("use", "sig") == "sig"
                and isinstance(jwk.get("kid"), str)
            }
        except jwt.PyJWTError as err:
            raise JwksError(f"unusable key published by {issuer}") from err

    def _get(self, url: str) -> dict[str, Any]:
        try:
            document = self._fetch_json(url)
        except (httpx.HTTPError, ValueError) as err:
            raise JwksError(f"could not load {url}") from err
        if not isinstance(document, dict):
            raise JwksError(f"{url} did not return a JSON object")
        return document
