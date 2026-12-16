"""Run the demo cases against live services and print a pass/fail table.

Started by caller/demo.sh. Exits non-zero if any case does not behave as expected.
"""

from __future__ import annotations

import base64
import json
import os
import sys
from collections.abc import Callable

import httpx

from caller.client import TIMEOUT_SECONDS, call_api, get_token

READER = "report-reader"
WRITER = "billing-worker"
STRANGER = "unknown-workload"


def claim_other_subject(token: str, subject: str) -> str:
    """Rewrite the subject inside a token and keep the old signature."""
    header, payload, signature = token.split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    claims["sub"] = subject
    forged = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    return f"{header}.{forged}.{signature}"


def build_cases(idp: str, api: str) -> list[tuple[str, int, Callable[[], int]]]:
    """Return (description, expected status, action) for each demo case."""

    def status(subject: str, method: str, path: str, audience: str = api) -> int:
        return call_api(api, method, path, get_token(idp, subject, audience)).status_code

    def edited_token() -> int:
        forged = claim_other_subject(get_token(idp, READER, api), WRITER)
        return call_api(api, "POST", "/v1/jobs", forged).status_code

    def after_rotation() -> int:
        httpx.post(f"{idp}/rotate", timeout=TIMEOUT_SECONDS).raise_for_status()
        return status(READER, "GET", "/v1/whoami")

    return [
        ("reader token, GET /v1/whoami", 200, lambda: status(READER, "GET", "/v1/whoami")),
        ("writer token, POST /v1/jobs", 202, lambda: status(WRITER, "POST", "/v1/jobs")),
        (
            "token issued for another audience",
            401,
            lambda: status(READER, "GET", "/v1/whoami", audience="http://other-service.internal"),
        ),
        ("reader token edited to claim the writer subject", 401, edited_token),
        ("subject not on the allow list", 403, lambda: status(STRANGER, "GET", "/v1/whoami")),
        ("reader token, POST /v1/jobs (writer only)", 403, lambda: status(READER, "POST", "/v1/jobs")),
        ("new token after the issuer rotated its key", 200, after_rotation),
    ]


def main() -> int:
    """Run every case, print the table, return a process exit code."""
    cases = build_cases(os.environ["IDP_URL"], os.environ["API_URL"])
    width = max(len(name) for name, _, _ in cases)
    print(f"{'CASE':<{width}}  EXPECT  GOT  RESULT")
    failures = 0
    for name, expected, action in cases:
        got = action()
        failures += got != expected
        print(f"{name:<{width}}  {expected:<6}  {got:<3}  {'PASS' if got == expected else 'FAIL'}")
    print(f"{len(cases) - failures}/{len(cases)} cases behaved as expected")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
