"""What the API accepts and what it refuses, and why."""

from __future__ import annotations

from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient

from api.auth import AuthError, TokenVerifier
from idp.keys import KeyStore, SigningKey
from idp.main import create_app as create_idp
from tests.conftest import FakeNetwork
from tests.tokens import (
    AUDIENCE,
    ISSUER,
    READER,
    WRITER,
    claims,
    hs256_with_public_key,
    sign,
    unsigned,
    with_flipped_signature_bit,
    with_subject,
)

OTHER_ISSUER = "http://other-idp.test"


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def without(claim: str) -> dict[str, object]:
    payload = claims()
    del payload[claim]
    return payload


# name, token builder (given the trusted issuer's keys), expected status, expected reason
REJECTED: list[tuple[str, Callable[[KeyStore], str], int, str]] = [
    (
        "wrong audience",
        lambda keys: sign(keys.current, claims(aud="http://other-service.test")),
        401,
        "bad_audience",
    ),
    (
        "audience list that merely includes this service",
        lambda keys: sign(keys.current, claims(aud=[AUDIENCE, "http://other-service.test"])),
        401,
        "bad_audience",
    ),
    ("expired", lambda keys: sign(keys.current, claims(lifetime=-120)), 401, "expired"),
    ("not yet valid", lambda keys: sign(keys.current, claims(starts_in=120)), 401, "not_yet_valid"),
    (
        "tampered signature",
        lambda keys: with_flipped_signature_bit(sign(keys.current, claims())),
        401,
        "bad_signature",
    ),
    (
        "payload edited after signing",
        lambda keys: with_subject(sign(keys.current, claims()), WRITER),
        401,
        "bad_signature",
    ),
    (
        "unknown key id",
        lambda keys: sign(KeyStore().current, claims()),
        401,
        "unknown_key",
    ),
    (
        "trusted key id, signed with another key",
        lambda keys: sign(SigningKey(keys.current.kid, KeyStore().current.private_key), claims()),
        401,
        "bad_signature",
    ),
    ("alg=none", lambda keys: unsigned(keys.current, claims()), 401, "bad_algorithm"),
    (
        "HS256 signed with the public key",
        lambda keys: hs256_with_public_key(keys.current, claims()),
        401,
        "bad_algorithm",
    ),
    ("no expiry claim", lambda keys: sign(keys.current, without("exp")), 401, "missing_claim"),
    ("not a token at all", lambda keys: "not-a-token", 401, "malformed"),
    (
        "subject not on the allow list",
        lambda keys: sign(keys.current, claims(sub="unknown-workload")),
        403,
        "subject_not_allowed",
    ),
]


def test_valid_token_is_accepted(api: TestClient, idp_keys: KeyStore) -> None:
    response = api.get("/v1/whoami", headers=bearer(sign(idp_keys.current, claims())))

    assert response.status_code == 200
    assert response.json() == {"issuer": ISSUER, "subject": READER, "role": "reader"}


def test_token_from_the_idp_token_endpoint_is_accepted(api: TestClient, idp_keys: KeyStore) -> None:
    idp = TestClient(create_idp(issuer=ISSUER, keys=idp_keys))
    token = idp.post("/token", json={"subject": WRITER, "audience": AUDIENCE}).json()["access_token"]

    response = api.get("/v1/whoami", headers=bearer(token))

    assert response.status_code == 200
    assert response.json()["role"] == "writer"


@pytest.mark.parametrize(
    ("build", "status", "reason"),
    [case[1:] for case in REJECTED],
    ids=[case[0] for case in REJECTED],
)
def test_bad_token_is_rejected(
    build: Callable[[KeyStore], str],
    status: int,
    reason: str,
    api: TestClient,
    verifier: TokenVerifier,
    idp_keys: KeyStore,
) -> None:
    token = build(idp_keys)

    with pytest.raises(AuthError) as refused:
        verifier.verify(token)
    assert (refused.value.status, refused.value.reason) == (status, reason)

    response = api.get("/v1/whoami", headers=bearer(token))
    assert response.status_code == status
    assert response.headers.get("WWW-Authenticate") == ("Bearer" if status == 401 else None)
    assert reason not in response.text  # the exact reason is logged, not sent to the caller


def test_wrong_issuer_is_rejected_without_fetching_its_keys(
    api: TestClient, verifier: TokenVerifier, network: FakeNetwork
) -> None:
    other_keys = KeyStore()
    network.serve(OTHER_ISSUER, create_idp(issuer=OTHER_ISSUER, keys=other_keys))
    token = sign(other_keys.current, claims(iss=OTHER_ISSUER))  # genuine, but from an issuer we do not trust

    with pytest.raises(AuthError) as refused:
        verifier.verify(token)

    assert (refused.value.status, refused.value.reason) == (401, "untrusted_issuer")
    assert api.get("/v1/whoami", headers=bearer(token)).status_code == 401
    assert network.requests == []


def test_untrusted_issuer_cannot_borrow_a_trusted_issuer_name(
    verifier: TokenVerifier, network: FakeNetwork
) -> None:
    other_keys = KeyStore()
    network.serve(OTHER_ISSUER, create_idp(issuer=OTHER_ISSUER, keys=other_keys))

    with pytest.raises(AuthError) as refused:
        verifier.verify(sign(other_keys.current, claims(iss=ISSUER)))

    assert refused.value.reason == "unknown_key"


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Basic abc"}, {"Authorization": "Bearer"}])
def test_missing_bearer_token_is_rejected(api: TestClient, headers: dict[str, str]) -> None:
    response = api.get("/v1/whoami", headers=headers)

    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_missing_token_reason(verifier: TokenVerifier) -> None:
    with pytest.raises(AuthError) as refused:
        verifier.verify(None)

    assert (refused.value.status, refused.value.reason) == (401, "missing_token")


def test_small_clock_difference_is_tolerated(api: TestClient, idp_keys: KeyStore) -> None:
    just_expired = sign(idp_keys.current, claims(lifetime=-5))
    starts_in_a_moment = sign(idp_keys.current, claims(starts_in=5))

    assert api.get("/v1/whoami", headers=bearer(just_expired)).status_code == 200
    assert api.get("/v1/whoami", headers=bearer(starts_in_a_moment)).status_code == 200


def test_healthz_needs_no_token(api: TestClient) -> None:
    response = api.get("/healthz")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_writer_route_accepts_the_writer_role(api: TestClient, idp_keys: KeyStore) -> None:
    response = api.post("/v1/jobs", headers=bearer(sign(idp_keys.current, claims(sub=WRITER))))

    assert response.status_code == 202
    assert response.json() == {"status": "accepted", "submitted_by": WRITER}


def test_writer_route_refuses_the_reader_role(api: TestClient, idp_keys: KeyStore) -> None:
    response = api.post("/v1/jobs", headers=bearer(sign(idp_keys.current, claims(sub=READER))))

    assert response.status_code == 403


def test_writer_route_refuses_a_missing_token(api: TestClient) -> None:
    assert api.post("/v1/jobs").status_code == 401
