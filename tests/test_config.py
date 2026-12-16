"""Settings come from the environment and have no permissive defaults."""

from __future__ import annotations

import pytest

from api.config import Settings, parse_trust_policy


def test_settings_are_read_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("API_AUDIENCE", "http://api.test")
    monkeypatch.setenv("API_TRUST_POLICY", '{"http://idp.test": {"report-reader": "reader"}}')
    monkeypatch.setenv("API_LEEWAY_SECONDS", "5")

    settings = Settings.from_env()

    assert settings.audience == "http://api.test"
    assert settings.trust_policy == {"http://idp.test": {"report-reader": "reader"}}
    assert settings.leeway_seconds == 5


@pytest.mark.parametrize("missing", ["API_AUDIENCE", "API_TRUST_POLICY"])
def test_audience_and_trust_policy_are_mandatory(monkeypatch: pytest.MonkeyPatch, missing: str) -> None:
    monkeypatch.setenv("API_AUDIENCE", "http://api.test")
    monkeypatch.setenv("API_TRUST_POLICY", "{}")
    monkeypatch.delenv(missing)

    with pytest.raises(KeyError):
        Settings.from_env()


@pytest.mark.parametrize(
    "raw",
    ['["http://idp.test"]', '{"http://idp.test": ["report-reader"]}', '{"http://idp.test": {"report-reader": 1}}'],
)
def test_trust_policy_with_the_wrong_shape_is_refused(raw: str) -> None:
    with pytest.raises(ValueError):
        parse_trust_policy(raw)
