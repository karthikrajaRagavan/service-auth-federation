"""Protected API. Every route except /healthz needs a verified bearer token."""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

from api.auth import AuthError, Identity, TokenVerifier
from api.config import Settings
from api.jwks import JwksCache

log = logging.getLogger("api.auth")

# Callers get a fixed message per status. The exact reason goes to the log only,
# so a failed attempt does not tell an attacker which check to work on next.
_PUBLIC_DETAIL = {
    401: "missing or invalid token",
    403: "not allowed",
    503: "token issuer unavailable",
}

_bearer = HTTPBearer(auto_error=False, description="OIDC token from an allow-listed issuer")


class WhoAmI(BaseModel):
    """The verified identity of the caller."""

    issuer: str
    subject: str
    role: str


class JobAccepted(BaseModel):
    """Acknowledgement of a submitted job."""

    status: str
    submitted_by: str


def current_identity(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> Identity:
    """Verify the bearer token and return who is calling."""
    verifier: TokenVerifier = request.app.state.verifier
    try:
        return verifier.verify(credentials.credentials if credentials else None)
    except AuthError as err:
        log.warning("request refused: %s", err.reason)
        headers = {"WWW-Authenticate": "Bearer"} if err.status == 401 else None
        raise HTTPException(err.status, _PUBLIC_DETAIL[err.status], headers) from err


def require_role(role: str) -> Callable[[Identity], Identity]:
    """Build a dependency that only lets callers with this role through."""

    def check(identity: Annotated[Identity, Depends(current_identity)]) -> Identity:
        if identity.role != role:
            log.warning("request refused: role %s needed, caller has %s", role, identity.role)
            raise HTTPException(403, _PUBLIC_DETAIL[403])
        return identity

    return check


def create_app(settings: Settings | None = None, jwks: JwksCache | None = None) -> FastAPI:
    """Build the API. Settings come from the environment unless passed in."""
    settings = settings or Settings.from_env()
    jwks = jwks or JwksCache(
        min_refresh_seconds=settings.jwks_min_refresh_seconds,
        max_age_seconds=settings.jwks_max_age_seconds,
    )
    app = FastAPI(title="Protected API")
    app.state.verifier = TokenVerifier(settings, jwks)

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        """Liveness check. Open on purpose and returns nothing sensitive."""
        return {"status": "ok"}

    @app.get("/v1/whoami")
    def whoami(identity: Annotated[Identity, Depends(current_identity)]) -> WhoAmI:
        """Return the verified subject and the role it maps to."""
        return WhoAmI(issuer=identity.issuer, subject=identity.subject, role=identity.role)

    @app.post("/v1/jobs", status_code=202)
    def submit_job(identity: Annotated[Identity, Depends(require_role("writer"))]) -> JobAccepted:
        """Accept a job. Only callers with the writer role may do this."""
        return JobAccepted(status="accepted", submitted_by=identity.subject)

    return app
