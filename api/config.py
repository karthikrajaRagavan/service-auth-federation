"""API settings, read from environment variables."""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass

TrustPolicy = Mapping[str, Mapping[str, str]]


@dataclass(frozen=True)
class Settings:
    """Who this service is and whom it trusts.

    trust_policy maps issuer -> subject -> role. An issuer that is not a key
    is not trusted at all. A subject is only meaningful together with the
    issuer that vouched for it, so the two are never looked up separately.
    """

    audience: str
    trust_policy: TrustPolicy
    leeway_seconds: int = 30
    jwks_min_refresh_seconds: float = 10.0
    jwks_max_age_seconds: float = 3600.0

    @classmethod
    def from_env(cls) -> Settings:
        """Load settings. API_AUDIENCE and API_TRUST_POLICY have no default on purpose."""
        return cls(
            audience=os.environ["API_AUDIENCE"],
            trust_policy=parse_trust_policy(os.environ["API_TRUST_POLICY"]),
            leeway_seconds=int(os.environ.get("API_LEEWAY_SECONDS", "30")),
            jwks_min_refresh_seconds=float(os.environ.get("API_JWKS_MIN_REFRESH_SECONDS", "10")),
            jwks_max_age_seconds=float(os.environ.get("API_JWKS_MAX_AGE_SECONDS", "3600")),
        )


def parse_trust_policy(raw: str) -> TrustPolicy:
    """Parse '{"<issuer>": {"<subject>": "<role>"}}' and reject any other shape."""
    policy = json.loads(raw)
    well_formed = isinstance(policy, dict) and all(
        isinstance(subjects, dict) and all(isinstance(role, str) for role in subjects.values())
        for subjects in policy.values()
    )
    if not well_formed:
        raise ValueError("API_TRUST_POLICY must be a JSON object: issuer -> subject -> role")
    return policy
