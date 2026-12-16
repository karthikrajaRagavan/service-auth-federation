"""Key rotation, refresh limits and issuer outages."""

from __future__ import annotations

from fastapi.testclient import TestClient

from idp.keys import KeyStore
from idp.main import create_app as create_idp
from tests.conftest import FakeClock, FakeNetwork
from tests.tokens import ISSUER, claims, sign


def whoami_status(api: TestClient, token: str) -> int:
    return api.get("/v1/whoami", headers={"Authorization": f"Bearer {token}"}).status_code


def test_keys_are_fetched_once_and_then_served_from_the_cache(
    api: TestClient, idp_keys: KeyStore, network: FakeNetwork
) -> None:
    for _ in range(3):
        assert whoami_status(api, sign(idp_keys.current, claims())) == 200

    assert network.requests == [f"{ISSUER}/.well-known/openid-configuration", f"{ISSUER}/jwks.json"]


def test_new_key_is_picked_up_after_rotation(
    api: TestClient, idp_keys: KeyStore, network: FakeNetwork, clock: FakeClock
) -> None:
    assert whoami_status(api, sign(idp_keys.current, claims())) == 200
    new_key = idp_keys.rotate()
    clock.advance(11)

    assert whoami_status(api, sign(new_key, claims())) == 200
    assert network.jwks_fetches() == 2


def test_token_signed_before_rotation_still_verifies(api: TestClient, idp_keys: KeyStore) -> None:
    token = sign(idp_keys.current, claims())
    idp_keys.rotate()

    assert whoami_status(api, token) == 200


def test_refresh_is_rate_limited(
    api: TestClient, idp_keys: KeyStore, network: FakeNetwork, clock: FakeClock
) -> None:
    assert whoami_status(api, sign(idp_keys.current, claims())) == 200
    token = sign(idp_keys.rotate(), claims())

    assert whoami_status(api, token) == 401  # too soon after the last fetch
    assert network.jwks_fetches() == 1
    clock.advance(11)
    assert whoami_status(api, token) == 200


def test_made_up_key_ids_do_not_cause_a_fetch_each(
    api: TestClient, idp_keys: KeyStore, network: FakeNetwork
) -> None:
    for _ in range(5):
        assert whoami_status(api, sign(KeyStore().current, claims())) == 401

    assert network.jwks_fetches() == 1


def test_withdrawn_key_is_refused_once_the_cache_is_too_old(
    api: TestClient, idp_keys: KeyStore, clock: FakeClock
) -> None:
    token = sign(idp_keys.current, claims(lifetime=7200))
    assert whoami_status(api, token) == 200
    idp_keys.rotate()
    idp_keys.rotate()  # the first key is no longer published

    assert whoami_status(api, token) == 200  # still cached
    clock.advance(3600)
    assert whoami_status(api, token) == 401


def test_unreachable_issuer_gives_503(api: TestClient, idp_keys: KeyStore, network: FakeNetwork) -> None:
    network.down = True

    response = api.get(
        "/v1/whoami", headers={"Authorization": f"Bearer {sign(idp_keys.current, claims())}"}
    )

    assert response.status_code == 503
    assert "WWW-Authenticate" not in response.headers


def test_cached_keys_keep_working_while_the_issuer_is_down(
    api: TestClient, idp_keys: KeyStore, network: FakeNetwork
) -> None:
    token = sign(idp_keys.current, claims())
    assert whoami_status(api, token) == 200
    network.down = True

    assert whoami_status(api, token) == 200


def test_discovery_document_naming_another_issuer_is_refused(
    api: TestClient, idp_keys: KeyStore, network: FakeNetwork
) -> None:
    network.serve(ISSUER, create_idp(issuer="http://someone-else.test", keys=idp_keys))

    assert whoami_status(api, sign(idp_keys.current, claims())) == 503
