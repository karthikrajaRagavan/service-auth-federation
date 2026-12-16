# Mapping the local demo to Google Cloud

**Status: reference, not exercised by the tests.** Nothing on this page was run
while building this repository. No Google Cloud project was created or called.
The commands are written from the documented behaviour of `gcloud` and should
be checked against the current Google Cloud documentation before use. Every
name below is a placeholder.

## How the pieces line up

| Local demo | Google Cloud |
| --- | --- |
| `idp/` signs tokens and publishes a JWKS | Google signs ID tokens for service accounts. Issuer `https://accounts.google.com`, keys listed in its discovery document |
| `caller/` asks the IdP for a token with an audience | The caller asks the metadata server (or the IAM Credentials API) for an ID token with an audience |
| `API_AUDIENCE` is the API's own URL | The audience is the URL of the receiving service |
| `API_TRUST_POLICY`: issuer -> subject -> role | IAM binding on the receiving service (`roles/run.invoker`), plus an allow list in the application if it needs roles of its own |
| Token checks in `api/auth.py` | Done by the platform in front of the service when it requires authentication. Can be repeated in the application |
| A workload that is not in your cloud | Workload Identity Federation: the outside token is exchanged for a short-lived Google credential |

## Placeholders used below

```bash
PROJECT_ID=my-project
REGION=us-central1
RECEIVER=receiver                 # the protected service
CALLER_SA=caller-sa               # identity of a caller inside Google Cloud
FEDERATED_SA=federated-caller-sa  # identity that outside callers impersonate
POOL_ID=my-pool
PROVIDER_ID=my-provider
```

## Part 1: service to service inside Google Cloud

The caller runs as a service account. Google signs an ID token for that
account, with the receiving service's URL as the audience. The receiving
service accepts the call only if the token is valid and the account is allowed
to invoke it. No key file exists at any point.

Create an identity for the caller:

```bash
gcloud iam service-accounts create "$CALLER_SA" \
  --project="$PROJECT_ID" \
  --display-name="Caller workload"
```

Deploy the receiving service so that it refuses unauthenticated calls
(`IMAGE` is your container image):

```bash
gcloud run deploy "$RECEIVER" \
  --project="$PROJECT_ID" \
  --region="$REGION" \
  --image="IMAGE" \
  --no-allow-unauthenticated
```

Allow only the caller's identity to invoke it:

```bash
gcloud run services add-iam-policy-binding "$RECEIVER" \
  --project="$PROJECT_ID" \
  --region="$REGION" \
  --member="serviceAccount:${CALLER_SA}@${PROJECT_ID}.iam.gserviceaccount.com" \
  --role="roles/run.invoker"
```

Read the receiving service's URL. This is the audience:

```bash
RECEIVER_URL=$(gcloud run services describe "$RECEIVER" \
  --project="$PROJECT_ID" \
  --region="$REGION" \
  --format="value(status.url)")
```

The caller must run as `CALLER_SA`. On Cloud Run that is the
`--service-account` flag of `gcloud run deploy`. At run time the caller gets a
token from the metadata server and sends it as a bearer token:

```bash
TOKEN=$(curl --silent \
  --header "Metadata-Flavor: Google" \
  "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity?audience=${RECEIVER_URL}")

curl --header "Authorization: Bearer ${TOKEN}" "${RECEIVER_URL}/v1/whoami"
```

In Python the same step is `google.oauth2.id_token.fetch_id_token(request, audience)`
from the `google-auth` library.

To try the receiving service by hand without a caller deployment, a person who
is allowed to impersonate the caller's service account (role
`roles/iam.serviceAccountTokenCreator` on it) can mint the same kind of token:

```bash
gcloud auth print-identity-token \
  --impersonate-service-account="${CALLER_SA}@${PROJECT_ID}.iam.gserviceaccount.com" \
  --audiences="$RECEIVER_URL"
```

### Verifying the token in the application

With `--no-allow-unauthenticated` the platform checks signature, expiry,
audience and the IAM binding before the request reaches the container. A
service that runs where no such front door exists, or that wants its own
subject-to-role mapping, verifies the token itself, the same way `api/auth.py`
does:

```python
from google.auth.transport import requests
from google.oauth2 import id_token

claims = id_token.verify_oauth2_token(token, requests.Request(), audience=RECEIVER_URL)
```

Notes for the allow list:

- The issuer is `https://accounts.google.com`. Its discovery document is at
  `https://accounts.google.com/.well-known/openid-configuration`.
- For a service account, `sub` is the account's numeric unique ID, not its
  e-mail address. Tokens from the metadata server normally also carry `email`
  and `email_verified`. Look at the claims of a real token from your
  environment before deciding which one to match on.
- In principle the API in this repository could be pointed at Google as an
  issuer through `API_TRUST_POLICY`, with numeric IDs as subjects. That
  combination was not tried.

## Part 2: callers outside Google Cloud (Workload Identity Federation)

A workload on another cloud or on premises already has an identity from its
own platform: an OIDC token, or signed AWS credentials. Workload Identity
Federation lets Google trust that identity directly, so the workload never
holds a Google service account key.

The flow at run time:

1. The workload gets a token from its own identity provider.
2. It sends that token to Google's Security Token Service. Google checks it
   against the provider configured in the pool and returns a short-lived
   federated token.
3. With the federated token it impersonates a service account and receives a
   short-lived Google credential. For calling a service like the one in part 1,
   that is an ID token whose audience is the receiving service's URL.
4. It calls the service with that token, exactly as in part 1.

### Set-up

Enable the APIs involved and look up the project number, which the principal
names below need:

```bash
gcloud services enable \
  iam.googleapis.com iamcredentials.googleapis.com sts.googleapis.com \
  --project="$PROJECT_ID"

PROJECT_NUMBER=$(gcloud projects describe "$PROJECT_ID" --format="value(projectNumber)")
```

Create a pool. A pool is a namespace for outside identities:

```bash
gcloud iam workload-identity-pools create "$POOL_ID" \
  --project="$PROJECT_ID" \
  --location="global" \
  --display-name="External workloads"
```

Add a provider that describes the outside identity provider. For an OIDC
issuer:

```bash
gcloud iam workload-identity-pools providers create-oidc "$PROVIDER_ID" \
  --project="$PROJECT_ID" \
  --location="global" \
  --workload-identity-pool="$POOL_ID" \
  --issuer-uri="https://idp.example.com" \
  --attribute-mapping="google.subject=assertion.sub" \
  --attribute-condition="assertion.sub == 'billing-worker'"
```

- **Issuer URI** plays the role of the issuer allow list in `api/auth.py`.
  Google reads the issuer's discovery document and JWKS to verify signatures.
  The issuer must be reachable over HTTPS, so the localhost IdP in this
  repository cannot be registered as it is. Providers can also be given the
  issuer's keys as an uploaded JWKS file for issuers that are not publicly
  reachable; see the provider documentation for that option.
- **Attribute mapping** turns claims of the outside token (`assertion.*`) into
  Google attributes. `google.subject` is required and is what shows up in IAM
  and in audit logs. Further claims can be mapped to `attribute.NAME` and used
  in IAM bindings.
- **Attribute condition** is a CEL expression that must be true for a token to
  be accepted at all. It is the equivalent of the subject allow list. Without
  it, every identity the issuer can produce may enter the pool. For an issuer
  shared by many tenants, a condition that pins your own tenant is essential.
- **Audience.** By default the outside token's `aud` must be the provider's
  full resource name:
  `https://iam.googleapis.com/projects/PROJECT_NUMBER/locations/global/workloadIdentityPools/POOL_ID/providers/PROVIDER_ID`.
  Other values can be accepted with `--allowed-audiences`.

For a caller on AWS the provider is created with `create-aws` and the AWS
account ID instead of an issuer URI:

```bash
gcloud iam workload-identity-pools providers create-aws "$PROVIDER_ID" \
  --project="$PROJECT_ID" \
  --location="global" \
  --workload-identity-pool="$POOL_ID" \
  --account-id="123456789012"
```

Add an attribute mapping and condition there as well, to limit which AWS roles
are accepted. A caller on Azure uses an OIDC provider whose issuer is the
tenant's token issuer.

Create the service account that outside callers act as, and let exactly one
outside subject impersonate it:

```bash
gcloud iam service-accounts create "$FEDERATED_SA" \
  --project="$PROJECT_ID" \
  --display-name="Identity for federated callers"

gcloud iam service-accounts add-iam-policy-binding \
  "${FEDERATED_SA}@${PROJECT_ID}.iam.gserviceaccount.com" \
  --project="$PROJECT_ID" \
  --role="roles/iam.workloadIdentityUser" \
  --member="principal://iam.googleapis.com/projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${POOL_ID}/subject/billing-worker"
```

To admit a group of identities instead of one subject, the member takes the
form
`principalSet://iam.googleapis.com/projects/PROJECT_NUMBER/locations/global/workloadIdentityPools/POOL_ID/attribute.NAME/VALUE`,
where `attribute.NAME` is one of the mapped attributes.

Give that service account the one permission it needs on the receiving
service:

```bash
gcloud run services add-iam-policy-binding "$RECEIVER" \
  --project="$PROJECT_ID" \
  --region="$REGION" \
  --member="serviceAccount:${FEDERATED_SA}@${PROJECT_ID}.iam.gserviceaccount.com" \
  --role="roles/run.invoker"
```

Generate a credential configuration file for the outside workload. It tells
Google's client libraries where to find the outside token and which provider
and service account to use. It holds no secret:

```bash
gcloud iam workload-identity-pools create-cred-config \
  "projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${POOL_ID}/providers/${PROVIDER_ID}" \
  --service-account="${FEDERATED_SA}@${PROJECT_ID}.iam.gserviceaccount.com" \
  --credential-source-file="/var/run/secrets/tokens/idp-token" \
  --output-file="credential-config.json"
```

`--credential-source-file` is the path where the workload's platform writes
its own token. The workload points `GOOGLE_APPLICATION_CREDENTIALS` at the
generated file, and the client libraries then perform steps 1 to 3 of the flow
on their own.

For step 3, the ID token for the receiving service comes from the IAM
Credentials API method `generateIdToken` on the service account, with the
receiving service's URL as the audience. `roles/iam.workloadIdentityUser` is
the role documented for impersonation through a pool. If the ID token request
is refused, the role that names that permission explicitly is
`roles/iam.serviceAccountOpenIdTokenCreator`. Check this in your project
rather than relying on this page.

## What carries over from the local demo

- Audience is always the receiving service, never a wildcard.
- The issuer is fixed by configuration, never taken from the token.
- The subject is narrowed twice: by the attribute condition when the outside
  token enters the pool, and by the IAM binding on the service account.
- Every credential in the chain is short-lived. Nothing is stored that would
  need rotating.

## Doubts worth checking before use

- Flag names are given from memory of the `gcloud` reference. Run each command
  with `--help` first.
- Whether `roles/iam.workloadIdentityUser` alone is enough to mint ID tokens
  (see above).
- Which claims (`sub` only, or `sub` and `email`) your Google-signed tokens
  carry.
- Organisation policies can restrict which outside issuers and AWS accounts a
  pool may trust. Those are not covered here.
