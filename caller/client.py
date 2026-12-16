"""A workload that gets a token from the identity provider and calls the API.

Usage: python -m caller.client --subject report-reader --path /v1/whoami
"""

from __future__ import annotations

import argparse
import os

import httpx

TIMEOUT_SECONDS = 5.0


def get_token(idp_url: str, subject: str, audience: str) -> str:
    """Ask the identity provider for a token meant for one audience."""
    response = httpx.post(
        f"{idp_url}/token",
        json={"subject": subject, "audience": audience},
        timeout=TIMEOUT_SECONDS,
    )
    response.raise_for_status()
    return response.json()["access_token"]


def call_api(api_url: str, method: str, path: str, token: str) -> httpx.Response:
    """Call the API with the token as a bearer credential."""
    return httpx.request(
        method,
        f"{api_url}{path}",
        headers={"Authorization": f"Bearer {token}"},
        timeout=TIMEOUT_SECONDS,
    )


def main() -> None:
    """Fetch a token for --subject, call --path, print the status and body."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--idp", default=os.environ.get("IDP_URL", "http://127.0.0.1:9000"))
    parser.add_argument("--api", default=os.environ.get("API_URL", "http://127.0.0.1:8000"))
    parser.add_argument("--subject", required=True, help="workload name to request a token for")
    parser.add_argument("--method", default="GET")
    parser.add_argument("--path", default="/v1/whoami")
    args = parser.parse_args()

    token = get_token(args.idp, args.subject, audience=args.api)
    response = call_api(args.api, args.method, args.path, token)
    print(response.status_code, response.text)


if __name__ == "__main__":
    main()
