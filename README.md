# service-auth-federation

Service-to-service authentication without shared secrets: OIDC tokens verified
against a JWKS, plus workload identity federation for callers outside your
cloud. Runs end to end on a laptop.

## The problem

When one service calls another, the usual shortcut is a shared API key or a
downloaded service account key. Those are long-lived. They get copied into
config files and CI variables, they have to be rotated by hand, and anyone who
finds one can use it until someone notices.

The alternative shown here: the caller's platform already knows which workload
it is running, so it issues that workload a signed token that lives for a few
minutes and is valid for one receiving service only. The receiving service
checks the signature against the issuer's public keys. Nothing secret is
shared between the two services, so there is nothing to rotate or leak.

## How it works

```
 caller workload           identity provider (idp/)          protected API (api/)
       |                             |                               |
       | 1. POST /token              |                               |
       |    subject, audience -----> |                               |
       | <---- 2. RS256 JWT, 5 min   |                               |
       |                             |                               |
       | 3. request with  Authorization: Bearer <JWT>  ------------> |
       |                             |                               |
       |                             | <--- 4. discovery document    |
       |                             |      and /jwks.json           |
       |                             |      (public keys, cached)    |
       |                             |                               |
       |                             |          5. check signature, algorithm,
       |                             |             issuer, audience, time,
       |                             |             subject -> role
       |                             |                               |
       | <------------------- 6. 200 with subject and role, or 401 / 403
```

The identity provider in `idp/` is a stand-in for the identity provider of an
external cloud. It is a test double: it issues a token for any workload name
it is asked for. A real provider only issues a token to a workload whose
identity the platform has attested.

[docs/google-cloud.md](docs/google-cloud.md) maps each piece to Google Cloud:
Google-signed ID tokens between services, and Workload Identity Federation for
callers on other clouds. That page is reference, not exercised by the tests.

## Layout

```
idp/      simulated OIDC identity provider (discovery, JWKS, /token, /rotate)
api/      protected FastAPI service
            auth.py    token checks, no web framework code
            jwks.py    key cache with refresh on unknown key id
            config.py  settings from environment variables
            main.py    routes and dependencies
caller/   client, demo cases, demo.sh
tests/    pytest suite, runs in process with no network
docs/     Google Cloud mapping (reference, not exercised by the tests)
```

## Quick start

Needs Python 3.11, `make`, `bash` and `curl`.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
make test
make demo
```

### `make test`

Output observed (pytest header and the text of the warning left out):

```
tests/test_api_auth.py ..........................                        [ 55%]
tests/test_config.py ......                                              [ 68%]
tests/test_idp.py ......                                                 [ 80%]
tests/test_jwks_cache.py .........                                       [100%]

======================== 47 passed, 1 warning in 1.72s =========================
```

The one warning is a deprecation notice from Starlette's test client about its
HTTP client library. It comes from the dependency, not from this code.

### `make demo`

Starts the identity provider on `127.0.0.1:9000` and the API on
`127.0.0.1:8000`, runs seven cases over real HTTP, prints the table and stops
both processes by PID. Output observed:

```
CASE                                             EXPECT  GOT  RESULT
reader token, GET /v1/whoami                     200     200  PASS
writer token, POST /v1/jobs                      202     202  PASS
token issued for another audience                401     401  PASS
reader token edited to claim the writer subject  401     401  PASS
subject not on the allow list                    403     403  PASS
reader token, POST /v1/jobs (writer only)        403     403  PASS
new token after the issuer rotated its key       200     200  PASS
7/7 cases behaved as expected
```

If a port is taken the script stops before starting anything. Pick other ports
with `IDP_PORT=9011 API_PORT=8011 make demo`. Server logs go to `.demo-logs/`
(git-ignored); the API log shows the reason for each refusal.

### Calling the API by hand

With both services running (see `caller/demo.sh` for the two start commands):

```bash
python -m caller.client --subject report-reader --path /v1/whoami
python -m caller.client --subject billing-worker --method POST --path /v1/jobs
```

Output observed:

```
200 {"issuer":"http://127.0.0.1:9000","subject":"report-reader","role":"reader"}
202 {"status":"accepted","submitted_by":"billing-worker"}
```

## Routes

| Route | Access |
| --- | --- |
| `GET /healthz` | open |
| `GET /v1/whoami` | any subject on the allow list; returns issuer, subject and role |
| `POST /v1/jobs` | role `writer` only |

## Checks the API performs

All of them are in `api/auth.py` and `api/jwks.py`.

| Check | Refusal | Why it matters |
| --- | --- | --- |
| A bearer token is present | 401 | No token, no identity. |
| Header algorithm is RS256, and the decoder accepts RS256 only | 401 | A token must not choose how it is verified. `alg=none` would mean no signature. HS256 would let anyone forge tokens using the public key as the HMAC secret. |
| Issuer is on the allow list, checked before any key is fetched | 401 | Otherwise anyone could run an issuer, sign a valid token and point the API at their own keys. |
| Key id belongs to that issuer's published keys | 401 | The key must come from the issuer's JWKS, not from the token. |
| Signature verifies | 401 | Proves the issuer wrote these claims and nobody edited them. |
| Audience is exactly this service (one value, no list) | 401 | A token meant for another service must not be replayed here. |
| `exp`, `nbf`, `iat` hold, with 30 seconds of leeway | 401 | A stolen token is useful for minutes, not forever. The leeway absorbs clock drift. |
| `iss`, `sub`, `aud`, `iat`, `exp` are all present | 401 | A token without an expiry or an audience would skip those checks. |
| Subject is on the allow list of its issuer, which gives it a role | 403 | A valid signature says who is calling, not that they may call. Subjects are looked up per issuer, so the same name from another issuer means nothing. |
| Role matches the route | 403 | Least privilege: a reader cannot submit jobs. |
| Issuer keys can be loaded | 503 | If the keys cannot be fetched the API refuses instead of guessing. Keys already cached keep working. |

The key cache refreshes when a token carries a key id it has not seen, which
is how key rotation is picked up. Refreshes are limited to one per issuer per
10 seconds, so made-up key ids cannot be used to make the API hammer the
issuer. A key set older than one hour is fetched again before use, so a key
the issuer has withdrawn stops being accepted.

The caller always receives the same short message for a given status. The
specific reason is written to the server log only.

## Configuration

| Variable | Used by | Meaning | Default |
| --- | --- | --- | --- |
| `API_AUDIENCE` | api | The value tokens must carry in `aud`. Use the service's own URL. | none, required |
| `API_TRUST_POLICY` | api | JSON: issuer -> subject -> role | none, required |
| `API_LEEWAY_SECONDS` | api | Allowed clock difference | 30 |
| `API_JWKS_MIN_REFRESH_SECONDS` | api | Minimum time between key fetches per issuer | 10 |
| `API_JWKS_MAX_AGE_SECONDS` | api | Maximum age of cached keys | 3600 |
| `IDP_ISSUER` | idp | The issuer URL written into tokens | `http://127.0.0.1:9000` |
| `IDP_TOKEN_TTL_SECONDS` | idp | Token lifetime | 300 |

The API does not start without an audience and a trust policy. There is no
default that trusts anyone.

## What was tested

Run on macOS with Python 3.11.0 and the versions pinned in `requirements.txt`.

- The pytest suite, 47 tests, all in process. A fixture fails any test that
  tries to open a network connection.
  - Accepted: a valid token, and a token from the IdP's `/token` endpoint.
  - Refused with 401: wrong audience, an audience list that only includes this
    service, wrong issuer, expired, not yet valid, one flipped signature bit,
    payload edited after signing, unknown key id, a trusted key id signed with
    another key, `alg=none`, HS256 signed with the public key, missing `exp`,
    a string that is not a token, a missing or non-bearer `Authorization`
    header.
  - Refused with 403: subject not on the allow list, reader role on the
    writer route.
  - For each refused token the test also checks the internal reason, so a
    token cannot pass the test by failing a different check than intended.
  - Key cache: one fetch then cache hits, new key accepted after rotation, a
    token signed before rotation still accepted, refresh rate limit, made-up
    key ids cause one fetch and not five, withdrawn key refused once the cache
    is too old, 503 when the issuer is unreachable, cached keys still work
    while the issuer is down, discovery document naming another issuer refused.
  - A wrong-issuer token causes no key fetch at all.
  - IdP: discovery document, JWKS holds public fields only, issued token
    verifies against the published key, rotation keeps the previous key.
- `make demo`: both services as real processes on localhost, seven cases over
  HTTP, including a key rotation. Also run on alternate ports, and with a port
  already taken (the script stopped with a message and left the other process
  alone). No server process was left running afterwards.
- `caller/client.py` by hand against the running services.

## What was not tested

- Anything on Google Cloud. `docs/google-cloud.md` is reference, not exercised
  by the tests. No command on that page was run.
- Any real identity provider. The only issuer the API has verified tokens from
  is the simulated one in this repository.
- TLS. The demo uses plain HTTP on the loopback interface.
- Load and concurrency. The key cache uses a lock around refreshes; that was
  not put under parallel traffic.
- Linux, Windows, and Python versions other than 3.11.0.
- This is a demonstration of a pattern. It has had no independent security
  review.

## Security notes

- **Pin the algorithm.** The verifier accepts RS256 and nothing else, both in
  an explicit header check and in the decoder's allow list.
- **Validate the audience.** One exact value per service. Without it, any
  token from a trusted issuer works against every service that trusts that
  issuer.
- **Short lifetimes.** Tokens last five minutes. There is no revocation list,
  so the lifetime is the limit on a stolen token. Token ids (`jti`) are issued
  but replays inside the lifetime are not tracked.
- **Least privilege.** Trust is per issuer and per subject, and each subject
  gets one role. An unknown subject gets nothing, even with a valid signature.
- **No key files.** The IdP keeps its private key in memory and publishes the
  public half only. The repository contains no keys, and `.gitignore` blocks
  common key and credential file names.
- **The simulated IdP is not safe to expose.** Its `/token` and `/rotate`
  endpoints have no caller check. Keep it on localhost.
- **Use HTTPS for a real issuer.** Keys fetched over plain HTTP can be swapped
  by anyone on the path.

## License

MIT. See [LICENSE](LICENSE).
