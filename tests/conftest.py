"""Shared fixtures. Everything runs in process: no sockets, no real clock for the key cache."""

from __future__ import annotations

import socket
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.auth import TokenVerifier
from api.config import Settings
from api.jwks import JwksCache
from api.main import create_app as create_api
from idp.keys import KeyStore
from idp.main import create_app as create_idp
from tests.tokens import AUDIENCE, ISSUER, READER, WRITER


class FakeNetwork:
    """Answers JSON fetches from in-process apps and records every URL asked for."""

    def __init__(self) -> None:
        self._clients: dict[str, TestClient] = {}
        self.requests: list[str] = []
        self.down = False

    def serve(self, base_url: str, app: FastAPI) -> None:
        """Make an app reachable under a base URL."""
        self._clients[base_url] = TestClient(app, base_url=base_url)

    def jwks_fetches(self) -> int:
        return sum(url.endswith("/jwks.json") for url in self.requests)

    def __call__(self, url: str) -> dict[str, Any]:
        self.requests.append(url)
        client = next((c for base, c in self._clients.items() if url.startswith(f"{base}/")), None)
        if self.down or client is None:
            raise httpx.ConnectError(f"cannot reach {url}")
        response = client.get(url)
        response.raise_for_status()
        return response.json()


class FakeClock:
    """A clock the tests move by hand."""

    def __init__(self) -> None:
        self.now = 1000.0

    def advance(self, seconds: float) -> None:
        self.now += seconds

    def __call__(self) -> float:
        return self.now


@pytest.fixture(autouse=True)
def no_real_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail any test that tries to open a network connection."""

    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("tests must not open network connections")

    monkeypatch.setattr(socket.socket, "connect", refuse)


@pytest.fixture
def idp_keys() -> KeyStore:
    return KeyStore()


@pytest.fixture
def network(idp_keys: KeyStore) -> FakeNetwork:
    network = FakeNetwork()
    network.serve(ISSUER, create_idp(issuer=ISSUER, keys=idp_keys))
    return network


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def settings() -> Settings:
    return Settings(audience=AUDIENCE, trust_policy={ISSUER: {READER: "reader", WRITER: "writer"}})


@pytest.fixture
def jwks(network: FakeNetwork, clock: FakeClock, settings: Settings) -> JwksCache:
    return JwksCache(
        fetch_json=network,
        min_refresh_seconds=settings.jwks_min_refresh_seconds,
        max_age_seconds=settings.jwks_max_age_seconds,
        clock=clock,
    )


@pytest.fixture
def verifier(settings: Settings, jwks: JwksCache) -> TokenVerifier:
    return TokenVerifier(settings, jwks)


@pytest.fixture
def api(settings: Settings, jwks: JwksCache) -> TestClient:
    return TestClient(create_api(settings, jwks))
