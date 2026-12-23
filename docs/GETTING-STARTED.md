# Getting Started — validate your first license in 5 minutes

This is the fastest path from a clean checkout to a **validated license**:
run the server → create a product → create a plan → issue a license →
validate it from an SDK. Everything below uses the public REST API and the
client SDKs — the same surface a real integrator hits.

> **Why an SDK for the last step?** License validation is a
> challenge/response: the server issues a geometric-proof challenge, the client
> solves it and submits the proof. The SDKs do this for you in one
> `validate()` call, so you don't hand-roll the proof. See
> [Geometric Proof, explained](./GEOMETRIC-PROOF-EXPLAINED.md).

## 0. Prerequisites

- Rust 1.100 (with `cargo`; pinned in `rust-toolchain.toml`, so `rustup` installs it on first build)
- PostgreSQL 15 or 16 reachable (the versions CI runs; the migrations need 13 or later)

```bash
createdb sawabona            # one-time, on a local PostgreSQL
```

No PostgreSQL at hand? Run one in Docker, and use
`postgresql://postgres:postgres@localhost:5432/sawabona` as the URL below:

```bash
docker run -d --name sawabona-pg -p 127.0.0.1:5432:5432 \
  -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=sawabona postgres:16-alpine
```

## 1. Run the server (migrations run automatically)

```bash
cd sawabona
SAWABONA_DATABASE__URL=postgresql://localhost:5432/sawabona \
  cargo run -p sawabona-api
```

Run it from the repository root: the development settings, including the two
fixture keys used below, are read from `config/development.toml` there. The
server listens on `127.0.0.1:8000`.

- Health: <http://localhost:8000/health>
- OpenAPI JSON: <http://localhost:8000/api-docs/openapi.json> — for an
  engine-operator key only (`Authorization: ApiKey <key>`), unless you start
  the engine with `SAWABONA_SERVER__PUBLIC_API_DOCS=true`. That also mounts
  Swagger UI at <http://localhost:8000/swagger-ui/index.html>; keep it to a
  development engine. See [API reference](reference/API-REFERENCE.md#openapi-contract).

> **Auth.** Management endpoints (create product/plan/license) always require a
> key — there is no open mode. Send it as `Authorization: ApiKey <key>`; the
> header `X-API-Key` is not read. The key must be an **admin** key: being in
> `SAWABONA_API_KEYS__KEYS` gets you past the door, and these routes then check
> `SAWABONA_API_KEYS__ADMIN_KEYS` (or `SAWABONA_ADMIN_API_KEY`) as well.
>
> `config/development.toml` ships two fixtures: `test-operator-key`, which is an
> admin key, and `test-admin-key`, which — despite its name — is a plain one. The
> commands below use the operator key and work against a local instance as
> written. Both are public in this repository, and the server refuses to start
> with either of them outside development.
>
> A few routes are open by design because the licence key is itself the
> credential: `/api/v1/licenses/validate`, the geometric-proof challenge and
> proof, `/api/v1/licenses/heartbeat`, and the public `/api/v1/catalogue`.

## 2. Create a product

```bash
curl -sX POST http://localhost:8000/api/v1/products \
  -H "Authorization: ApiKey test-operator-key" \
  -H "Content-Type: application/json" \
  -d '{"name":"My App","slug":"my-app","version":"1.0.0","description":"Demo product"}'
```

Copy the returned `id` (a UUID) → `PRODUCT_ID`.

The `slug` also becomes the product segment of every licence key, so it is
limited to **1-8 characters, lowercase letters, digits and inner hyphens, no
underscore** — a key is six underscore-separated segments and an underscore here
adds a seventh. For a longer name, pass a short `key_slug` beside it:
`{"name":"My Application","slug":"my-application","key_slug":"myapp", …}`.

## 3. Create a plan for that product

```bash
curl -sX POST http://localhost:8000/api/v1/plans \
  -H "Authorization: ApiKey test-operator-key" \
  -H "Content-Type: application/json" \
  -d '{"name":"Pro","product_id":"'"$PRODUCT_ID"'","slug":"pro","tier":"tier2","price_monthly":4900}'
```

Copy the returned plan `id` → `PLAN_ID`. (`price_monthly` is in minor units, e.g. cents;
`tier` is the plan's commercial level, `tier0` to `tier3`.)

## 4. Issue a license

The server **generates** the key — you do not supply one. The plaintext key is
returned **exactly once** (it is stored hashed); copy it now.

```bash
curl -sX POST http://localhost:8000/api/v1/licenses \
  -H "Authorization: ApiKey test-operator-key" \
  -H "Content-Type: application/json" \
  -d '{"product_id":"'"$PRODUCT_ID"'","plan_id":"'"$PLAN_ID"'","max_activations":5,"duration_days":365}'
```

```jsonc
// response (illustrative)
{
  "id": "…",
  "key": "saw_default-tenant_my-app_live_a1b2c3d4e5f6a7b8c9d0_f0e1",  // shown once — copy it
  "key_hash": "…",                                           // only the hash is stored
  "status": "active"
}
```

> The `live` / `test` segment is the environment of the API key that issued the
> licence: a key listed in `SAWABONA_API_KEYS__TEST_KEYS` mints `test` licences,
> any other key `live` ones.

## 5. Validate it from an SDK

Pick your language — every SDK exposes the same `validate()` surface and handles
the geometric-proof challenge internally. The SDKs are not on public package
registries yet; build the one you need from its repository (see the
[SDK index](./SDKS.md)). Python:

```python
from sawabona_sdk import LicenseClient

with LicenseClient(
    "http://localhost:8000",
    "saw_default-tenant_my-app_live_a1b2c3d4e5f6a7b8c9d0_f0e1",  # the key from step 4
    "my-app",                                            # product slug
    allow_insecure_http=True,      # plain HTTP to a local engine; drop it for https
    allow_unsigned_fallback=True,  # this engine has no signing key; see below
) as client:
    result = client.validate()
    print(result.is_valid())     # True
    print(result.features)       # the plan's features: [] for the plan above
    print(client.has_feature("pro"))  # False until the plan lists "pro"
```

Without `allow_insecure_http=True` the SDK refuses an `http://` URL: the licence
key travels in the request body. Without `allow_unsigned_fallback=True` it
refuses to start at all: the SDKs accept only signed answers, and the engine
started in step 1 has no signing key (`SAWABONA_CATALOG__SIGNING_KEY_B64`), so
it answers unsigned. An engine that signs is pinned instead, with
`trusted_keys` — see [Client SDKs](SDKS.md#trust-and-production).

Both opt-ins are for development. Each is refused when `SAWABONA_ENVIRONMENT`
— the SDKs' variable; the engine's own is `SAWABONA_SERVER__ENVIRONMENT` — is
`production`, `prod` or `staging`, and `allow_insecure_http` only ever reaches a
loopback address.

The same flow exists for Rust, TypeScript, Go, Java, C#, C, C++ and Ada — see
the **[SDK index](./SDKS.md)**.

> Validating directly over HTTP (`POST /api/v1/licenses/validate`) is possible
> but requires building and submitting a geometric proof yourself; the SDKs are
> the supported path.

## Retiring things

A license is **never deleted** over the API: it is the record of a sale, and
its audit and billing lineage must survive. Revoke it instead:
`POST /api/v1/licenses/{id}/revoke`.

A plan or a product can be taken off sale, or deleted outright:

- **Deactivate** → `PATCH /api/v1/plans/{id}` or `PATCH /api/v1/products/{id}`
  with `{"is_active": false}`. New licenses cannot be issued against an
  inactive product or plan; existing licenses are unaffected. Reactivate by
  patching `is_active` back to `true`.
- **Delete** → `DELETE /api/v1/plans/{id}` or `DELETE /api/v1/products/{id}`
  (204). Deleting a product takes its plans, price mappings and webhook
  endpoints with it. Both answer 409, naming what holds them, while a licence,
  a usage right or (for a product) an open checkout still points at them.

## Next steps

- **[SDK index](./SDKS.md)** — all client libraries + per-language quickstarts
- **[License service guide](guides/LICENSE-SERVICE-GUIDE.md)** — revoke, rotate, transfer, heartbeats, offline tokens
- **[API reference](./reference/API-REFERENCE.md)** — full endpoint surface
- **[Payment providers](./payments.md)** — wire Stripe / Paddle / PayPal / Mollie / Flutterwave / pawaPay to auto-issue licenses from webhooks
- **[Geometric proof, explained](./GEOMETRIC-PROOF-EXPLAINED.md)** — how validation actually works
- **[Production security checklist](./security/PRODUCTION-SECURITY-CHECKLIST.md)** — before you go live
