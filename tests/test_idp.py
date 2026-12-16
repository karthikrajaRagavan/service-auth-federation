"""The simulated identity provider: discovery, published keys, issued tokens."""

from __future__ import annotations

import jwt
import pytest
from fastapi.testclient import TestClient

from idp.keys import KeyStore
from idp.main import create_app
from tests.tokens import AUDIENCE, ISSUER, READER

PRIVATE_JWK_FIELDS = {"d", "p", "q", "dp", "dq", "qi", "oth"}


@pytest.fixture
def idp(idp_keys: KeyStore) -> TestClient:
    return TestClient(create_app(issuer=ISSUER, keys=idp_keys, ttl_seconds=120))


def published_kids(idp: TestClient) -> list[str]:
    return [jwk["kid"] for jwk in idp.get("/jwks.json").json()["keys"]]


def test_discovery_document_points_to_the_key_set(idp: TestClient) -> None:
    config = idp.get("/.well-known/openid-configuration").json()

    assert config["issuer"] == ISSUER
    assert config["jwks_uri"] == f"{ISSUER}/jwks.json"
    assert config["id_token_signing_alg_values_supported"] == ["RS256"]


def test_key_set_contains_public_material_only(idp: TestClient, idp_keys: KeyStore) -> None:
    (jwk,) = idp.get("/jwks.json").json()["keys"]

    assert jwk["kid"] == idp_keys.current.kid
    assert (jwk["kty"], jwk["use"], jwk["alg"]) == ("RSA", "sig", "RS256")
    assert not PRIVATE_JWK_FIELDS & jwk.keys()


def test_issued_token_verifies_against_the_published_key(idp: TestClient) -> None:
    body = idp.post("/token", json={"subject": READER, "audience": AUDIENCE}).json()
    token = body["access_token"]
    kid = jwt.get_unverified_header(token)["kid"]
    jwk = next(k for k in idp.get("/jwks.json").json()["keys"] if k["kid"] == kid)

    verified = jwt.decode(token, jwt.PyJWK(jwk).key, algorithms=["RS256"], audience=AUDIENCE, issuer=ISSUER)

    assert verified["sub"] == READER
    assert verified["exp"] - verified["iat"] == body["expires_in"] == 120
    assert body["token_type"] == "Bearer"


def test_rotation_signs_with_a_new_key_and_keeps_the_previous_one_published(idp: TestClient) -> None:
    (first,) = published_kids(idp)

    second = idp.post("/rotate").json()["kid"]
    token = idp.post("/token", json={"subject": READER, "audience": AUDIENCE}).json()["access_token"]

    assert jwt.get_unverified_header(token)["kid"] == second
    assert published_kids(idp) == [first, second]

    third = idp.post("/rotate").json()["kid"]
    assert published_kids(idp) == [second, third]


@pytest.mark.parametrize("body", [{"subject": "", "audience": AUDIENCE}, {"subject": READER}])
def test_token_request_needs_subject_and_audience(idp: TestClient, body: dict[str, str]) -> None:
    assert idp.post("/token", json=body).status_code == 422
