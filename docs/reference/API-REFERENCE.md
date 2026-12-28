# Sawabona API Reference

> Four providers are offered for new integrations: Stripe, Paddle, Mollie and pawaPay. PayPal and Flutterwave are being withdrawn from the offer; their existing adapters are still present in this engine version. Technical references below describe that code, not a recommendation to start a new integration.

**Engine version:** 0.1.0 (pre-1.0: the API may still change)
**Base URL:** `http://localhost:8000` (development) or your production domain

## Table of Contents

1. [Authentication](#authentication)
2. [Rate Limiting](#rate-limiting)
3. [Public Endpoints](#public-endpoints)
4. [Admin Endpoints](#admin-endpoints)
5. [Geometric Proof Protocol](#geometric-proof-protocol)
6. [Error Handling](#error-handling)
7. [Response Codes](#response-codes)

---

## Authentication

### Admin API Key

Admin endpoints require the `Authorization` header with the `ApiKey` scheme:

```bash
curl -H "Authorization: ApiKey your-admin-api-key" \
  http://localhost:8000/api/v1/products
```

**Note:** Every API route is under `/api/v1/`. The exceptions are `/health`
and the OpenAPI document at `/api-docs/openapi.json`.

### License Validation Token

`POST /api/v1/licenses/validate` returns a licence token (a JWT). It is
accepted on two routes only: tracking usage, and reading the licence's own
devices.

```bash
curl -X POST -H "Authorization: Bearer <licence-token>" \
  -H "Content-Type: application/json" \
  -d '{"event_type":"api_calls","units":1}' \
  http://localhost:8000/api/v1/licenses/usage
```

A token minted before the licence's key was rotated is refused with 401
`license_token_stale`: validate again with the current key.

---

## Endpoint Summary

The complete mounted surface (source of truth: `sawabona-api/src/routes.rs`,
mirrored by the `ApiDoc` OpenAPI spec). Auth legend: **Public** = no credential;
**Proof** = geometric challenge/response; **Signature** = provider webhook
signature; **Bearer** = license JWT; **Key** = `Authorization: ApiKey` (any
tier, ownership checked by the handler); **Admin** = `Authorization: ApiKey`
(admin tier); **Operator** = an admin-tier key restricted to no tenant and no
product (an engine-operator key); **product key** = a key listed in
`SAWABONA_API_KEYS__PRODUCT_KEYS`, confined to its products.

This table is held to the router: `sawabona-api/tests/docs_route_table_matches_the_router.rs`
compares its method-and-path pairs with the routes `routes.rs` mounts, in both
directions, and fails on a route missing from either. The **Auth** column is
written by hand: the test checks that a row exists, not that its tier is right.

| Method | Path | Auth |
| ------ | ---- | ---- |
| GET | `/health` | Public |
| GET | `/api/v1/admin/branding/tenants/{tenant}` | Admin |
| PUT | `/api/v1/admin/branding/tenants/{tenant}` | Admin |
| DELETE | `/api/v1/admin/branding/tenants/{tenant}` | Admin |
| GET | `/api/v1/admin/payments/providers` | Operator |
| GET | `/api/v1/admin/payments/providers/{provider}` | Operator |
| PUT | `/api/v1/admin/payments/providers/{provider}` | Operator |
| POST | `/api/v1/admin/payments/providers/{provider}/test` | Operator |
| GET | `/api/v1/admin/payments/tenants/{tenant}` | Admin |
| GET | `/api/v1/admin/payments/tenants/{tenant}/{provider}` | Admin |
| PUT | `/api/v1/admin/payments/tenants/{tenant}/{provider}` | Admin |
| DELETE | `/api/v1/admin/payments/tenants/{tenant}/{provider}` | Admin |
| GET | `/api/v1/admin/products/{product}/prices` | Admin or product key |
| PUT | `/api/v1/admin/products/{product}/prices` | Admin or product key |
| PATCH | `/api/v1/admin/products/{product}/prices` | Admin or product key |
| DELETE | `/api/v1/admin/products/{product}/prices` | Admin or product key |
| GET | `/api/v1/admin/read-tokens` | Operator |
| POST | `/api/v1/admin/read-tokens` | Operator |
| DELETE | `/api/v1/admin/read-tokens/{id}` | Operator |
| GET | `/api/v1/admin/refund-queue` | Admin |
| POST | `/api/v1/admin/refund-queue/incidents/{incident_id}/resolved` | Operator |
| POST | `/api/v1/admin/refund-queue/{intent_id}/refunded` | Admin |
| GET | `/api/v1/admin/signing-key/tenants/{tenant}` | Admin |
| PUT | `/api/v1/admin/signing-key/tenants/{tenant}` | Admin |
| PUT | `/api/v1/admin/signing-key/tenants/{tenant}/managed` | Admin |
| DELETE | `/api/v1/admin/signing-key/tenants/{tenant}` | Admin |
| PUT | `/api/v1/admin/stores/{store}/products` | Operator |
| GET | `/api/v1/admin/unattributed-licenses` | Operator |
| GET | `/api/v1/admin/unresolved-payments` | Operator |
| GET | `/api/v1/audit/unresolved` | Operator |
| GET | `/api/v1/audit/unresolved/summary` | Operator |
| POST | `/api/v1/billing-portal` | Key |
| GET | `/api/v1/catalog/public-key` | Public |
| GET | `/api/v1/catalogue` | Public |
| GET | `/api/v1/catalogue/markets` | Public |
| POST | `/api/v1/checkout` | Key |
| DELETE | `/api/v1/devices/{id}` | Key (not a licence token) |
| POST | `/api/v1/devices/{id}/deactivate` | Key (not a licence token) |
| POST | `/api/v1/geometric-proof/challenge` | Public |
| POST | `/api/v1/geometric-proof/prove` | Proof |
| GET | `/api/v1/issuer/licenses` | Key |
| GET | `/api/v1/issuer/licenses/{id}` | Key |
| GET | `/api/v1/issuer/licenses/{id}/devices` | Key |
| POST | `/api/v1/issuer/licenses/{id}/revoke` | Key |
| GET | `/api/v1/licenses` | Key |
| POST | `/api/v1/licenses` | Key |
| POST | `/api/v1/licenses/heartbeat` | Licence key in body |
| POST | `/api/v1/licenses/key/lookup` | Key |
| POST | `/api/v1/licenses/package-entitlement` | Proof |
| POST | `/api/v1/licenses/self/devices/release` | Licence key in body |
| POST | `/api/v1/licenses/self/offline-token` | Licence key in body |
| POST | `/api/v1/licenses/usage` | Bearer |
| POST | `/api/v1/licenses/validate` | Proof |
| GET | `/api/v1/licenses/{id}` | Key |
| POST | `/api/v1/licenses/{id}/activate` | Key |
| POST | `/api/v1/licenses/{id}/pending-key` | Key (the licence's holder or the product's owner) |
| POST | `/api/v1/licenses/{id}/offline-token` | Admin or product key |
| POST | `/api/v1/licenses/{id}/revoke` | Key |
| POST | `/api/v1/licenses/{id}/reissue` | Key |
| POST | `/api/v1/licenses/{id}/rotate` | Key |
| POST | `/api/v1/licenses/{id}/transfer` | Key |
| GET | `/api/v1/licenses/{license_id}/devices` | Key or Bearer |
| GET | `/api/v1/packages` | Admin, restricted to no tenant |
| GET | `/api/v1/payment-capabilities` | Key |
| GET | `/api/v1/payment-providers` | Key |
| POST | `/api/v1/plans` | Admin or product key |
| GET | `/api/v1/plans/{id}` | Key |
| PATCH | `/api/v1/plans/{id}` | Admin or product key |
| DELETE | `/api/v1/plans/{id}` | Admin or product key |
| GET | `/api/v1/plans/{id}/revisions` | Key |
| GET | `/api/v1/products` | Key |
| POST | `/api/v1/products` | Admin |
| GET | `/api/v1/products/by-slug/{slug}` | Key |
| GET | `/api/v1/products/{id}` | Key |
| PATCH | `/api/v1/products/{id}` | Admin or product key |
| DELETE | `/api/v1/products/{id}` | Admin or product key |
| GET | `/api/v1/products/{product_id}/audit` | Key |
| GET | `/api/v1/products/{product_id}/plans` | Key |
| GET | `/api/v1/products/{product}/offers` | Key |
| GET | `/api/v1/products/{slug}/catalog-snapshot` | Public (a read token when `SAWABONA_CATALOG__READ_TOKEN_REQUIRED` is on) |
| PUT | `/api/v1/products/{slug}/plan-schema` | Admin or product key |
| GET | `/api/v1/products/{slug}/plans/{plan_slug}` | Key |
| POST | `/api/v1/store-notifications/{store}` | Signature |
| POST | `/api/v1/store-purchases` | Key |
| GET | `/api/v1/subscription` | Key |
| POST | `/api/v1/subscription/cancel` | Key |
| POST | `/api/v1/subscription/resume` | Key |
| POST | `/api/v1/subscription/reactivate` | Key |
| POST | `/api/v1/subscription/plan` | Key |
| POST | `/api/v1/subscription/usage` | Key |
| POST | `/api/v1/subscription/usage/settle` | Key |
| POST | `/api/v1/admin/usage-operations/{id}/resolve` | Operator, matching environment |
| GET | `/api/v1/tenant` | Key |
| GET | `/api/v1/usage-rights` | Key |
| GET | `/api/v1/webhook-endpoints` | Admin or product key |
| POST | `/api/v1/webhook-endpoints` | Admin or product key |
| PATCH | `/api/v1/webhook-endpoints/{id}` | Admin or product key |
| DELETE | `/api/v1/webhook-endpoints/{id}` | Admin or product key |
| DELETE | `/api/v1/webhook-endpoints` | Admin or product key |
| POST | `/api/v1/webhooks/{provider}` | Signature |
| POST | `/api/v1/webhooks/{provider}/t/{tenant}` | Signature |

> This table is checked against `sawabona-api/src/routes.rs` by HTTP method
> and path. The **Auth** column is documented per handler and reviewed when
> authorization behavior changes.

---

## Rate Limiting

Rate limiting is a **single global per-IP token-bucket** applied to every
endpoint except `GET /health`. It is **not** tiered per endpoint, per API key,
or per license. It is on by default; the settings are in
[Environment Variables](ENV-VARS-REFERENCE.md#rate-limiting):

- `requests_per_second` — sustained refill rate per client IP (default `100`).
- `burst_size` — bucket capacity for short spikes (default `50`).

The client IP is the TCP peer. `X-Forwarded-For` is honoured **only** when the
peer is listed in `SAWABONA_SECURITY__TRUSTED_PROXIES`: the chain is then read
right to left and the first address that is not a trusted proxy is the client.
IPv6 clients are counted per /64 by default. With `SAWABONA_REDIS__URL` set,
every copy of the engine shares one budget per client. When a client exceeds
the limit the server responds **`429 Too Many Requests`** with the standard
error body (see [Error Handling](#error-handling)):

```json
{
  "error": "rate_limited",
  "message": "Rate Limited: Too many requests. Please try again later.",
  "status": 429
}
```

> The server does **not** emit `X-RateLimit-*` headers.

---

## Public Endpoints

### 1. Catalogue

What is sellable right now, and the provider price id to sell it at.

**Endpoint:** `GET /api/v1/catalogue`

Public and unauthenticated on purpose: a price list is public information, and
requiring a key to read it pushes sites and upgrade buttons back to hardcoding
the numbers, which then drift from the price that is actually billed.

One line per **offer**, on the engine owner's own payment account. A bundle is
one line naming what is actually for sale, not one line per product it contains.

Add `?provider=paddle` to read one provider's lines only. Without it every
provider's lines come back, and the same plan appears once per provider that
sells it — which is what a move between providers looks like while both are
mapped.

**Response:**

```json
{
  "items": [
    {
      "provider": "paddle",
      "product": "my-app",
      "plan": "Pro",
      "tier": "tier2",
      "amount": 4900,
      "currency": "eur",
      "interval": "month",
      "one_off": false,
      "days": null,
      "price_id": "pri_01j...",
      "machines_per_seat": 2
    },
    {
      "provider": "pawapay",
      "product": "my-app",
      "plan": "Pro",
      "tier": "tier2",
      "amount": 13053500,
      "currency": "xof",
      "interval": null,
      "one_off": true,
      "days": 30,
      "price_id": "pawapay-pro-30d",
      "machines_per_seat": 2
    }
  ]
}
```

`amount` is in minor units and is `null` for a contract-priced plan.
`machines_per_seat` is `null` when the plan caps nothing. `price_id` is the
provider's own identifier — the field is named for the role, not the provider,
because the engine sells through several.

**A line that renews and a line sold outright are both here.** `one_off` says
which: `false` with an `interval` is a subscription, `true` with `days` is a
period bought once that ends on its own. The amount and the currency of a
prepaid line come from the mapping itself, not from the plan — that is the one
place where two providers may quote different money for the same plan, because
they are selling different shapes.

A subscription's amount still comes from the PLAN, so two providers cannot
quote two prices for it. Deliberate, and not to be relaxed.

### 1b. Markets

Where a prepaid period can actually be bought.

**Endpoint:** `GET /api/v1/catalogue/markets[?provider=…]`

Public for the same reason the catalogue is: it states what is for sale and
where. One line per country a mobile-money provider will collect in, read from
the provider at request time and cached for fifteen minutes.

```json
{
  "items": [
    {
      "provider": "pawapay",
      "country": "SEN",
      "display_name": "Senegal",
      "prefix": "221",
      "currencies": ["XOF"],
      "operators": ["Orange Senegal", "Free Senegal"]
    }
  ]
}
```

`country` is ISO 3166-1 **alpha-3**, which is the spelling a mobile-money
checkout needs: four countries pay in XOF, so a currency cannot stand in for a
country. A buyer's country is therefore asked for at the till and sent as
`metadata.country` on `POST /api/v1/checkout`; without it such a provider
refuses to open a payment page, and says so.

An empty list is not "no market". Only a provider declaring `mobile_money` is
asked at all, and a provider that limits nothing says nothing. A provider that
will not answer gives **503**, never an empty list: answering empty would have
a page tell a buyer their country is not served, which is a different
statement and a wrong one. A market whose deposits are suspended is left out.

### 2. Validate License

Validates a license key with geometric proof and optional device binding. Returns a JWT token.

**Endpoint:** `POST /api/v1/licenses/validate`

**Request Body:**

```json
{
  "license_key": "saw_default-tenant_acme_live_a1b2c3d4e5f6a7b8c9d0_f0e1",
  "proof": {
    "challenge_id": "chal_b4d6232342754d0d",
    "proof": "base64-encoded-proof"
  },
  "device_fingerprint": "sha256-hardware-fingerprint",
  "device_name": "MacBook Pro",
  "device_type": "desktop",
  "device_os": "macOS",
  "device_os_version": "14.0"
}
```

The `device_*` fields are optional. When `device_fingerprint` is provided, the server
auto-registers new devices (subject to activation limits) and includes `device_fingerprint`
in the JWT claims.

**Response (200 OK):**

```json
{
  "token": "eyJ0eXAiOiJKV1QiLCJhbGc...",
  "features": ["export", "sso"],
  "expires_at": "2027-01-25T12:00:00Z",
  "permit": null,
  "quota": null,
  "device_count": 2,
  "device_limit": 5,
  "plan": "professional",
  "tier": "tier2",
  "plan_name": "Professional",
  "environment": "live",
  "entitlements": {
    "features": ["export", "sso"],
    "limits": { "devices": 5, "api_calls_month": null }
  },
  "signed_entitlement": { "...": "Ed25519-signed envelope, see below" }
}
```

`plan`, `tier`, `plan_name` and `entitlements` are left out of the JSON when
they do not apply; `signed_entitlement` is absent only when the engine has no
catalogue signing key (`SAWABONA_CATALOG__SIGNING_KEY_B64`).

`features` is the list of feature flags the licence's plan grants (the plan's
`features`). It is the same list as `entitlements.features`, and the same list
is signed into the JWT and the signed entitlement. It never holds the tier:
the plan's level is the separate `tier` field, and `plan` is the plan's slug.

**Refused when the product is switched off (400, `reason: product_deactivated`).**
A licence whose product an operator retired, or whose publisher's billing
switched it off, is refused here whatever its own status. The package
entitlement, the offline token and usage answer the same way. See
[Refusal codes](REFUSAL-CODES.md).

**Error Response (403 Forbidden)** — activation limit reached:

```json
{
  "error": "forbidden",
  "message": "Forbidden: Activation limit reached (5/5). Deactivate a device first.",
  "status": 403
}
```

> **Features & plan** are not a separate endpoint. They are carried as signed
> claims inside the JWT and the signed entitlement returned by
> `POST /api/v1/licenses/validate` (`features`, `plan`, `tier`, `plan_name`).
> The SDKs expose `has_feature(...)` over the signed `features`, so a plan
> granting `export` answers yes to `has_feature("export")`.

**`signed_entitlement`** is the Ed25519-signed copy of the answer, which a
client checks against a public key compiled into it. Two things to know when
pinning that key:

- **Whose key signs.** The product's owner, never the licence holder. When
  the product's owner registered a key (see [Signing Keys](#signing-keys)),
  that key signs; otherwise the engine's own does. A licence a customer bought
  from a vendor is signed with the vendor's key, and its claims still name the
  customer's tenant.
- **Clock tolerance.** `nbf` is `iat` minus 300 seconds, so a client clock up to
  five minutes behind the engine accepts a fresh entitlement. `exp` is not
  moved.
- **Lifetime.** Both grants — `token` and `signed_entitlement` — last 24 hours,
  and never past the licence's own `expires_at`. A licence ending in an hour
  gets grants that end with it.
- **Always the plan's answer.** A successful validation always carries the
  plan (`plan`, `tier`, `entitlements`). If the plan cannot be read, the
  validation fails with 500 and nothing is signed, rather than answering 200
  with a grant that unlocks nothing.

### 3. Track Usage

Count usage against the plan's monthly allowance (`max_api_calls`). See
[Track Usage](#track-usage) for the request and both answers, including the
`quota_exhausted` refusal a client must drop rather than retry.

### 4. Heartbeat

`POST /api/v1/licenses/heartbeat` with `{"license_key", "device_fingerprint"}`
keeps a floating seat alive. It always answers `200`; `active` says whether the
device still holds a seat, and when it does not, `reason` says what to do:

- `license_invalid` — the licence will not validate: unknown, revoked,
  suspended, expired, or its product is switched off (retired, or stopped by
  the publisher's billing). Stop; the seat is not renewed.
- `reactivate_required` — the licence is fine but this device holds no seat
  (never activated, or released after missing heartbeats). Call `/validate`
  again.

---

## Admin Endpoints

All admin endpoints require the `Authorization: ApiKey <key>` header. A
`Bearer` token is a licence token and is refused on every management route.

### Products

#### List Products

**Endpoint:** `GET /api/v1/products`

Paginated: `?limit=` (default 50, at most 200) and `?cursor=` (the previous
page's `next_cursor`). A tenant-bound key lists its own tenant's products, a
product key its own products.

**Response (200 OK):**

```json
{
  "items": [
    {
      "id": "uuid",
      "tenant_id": "default-tenant",
      "name": "My Product",
      "description": "Product description",
      "slug": "my-product",
      "key_slug": "my-product",
      "portal_configuration_id": null,
      "is_active": true,
      "version": "1.0.0",
      "require_gpv": false,
      "issues_key": true,
      "packages": [],
      "created_at": "2025-01-01T00:00:00Z",
      "updated_at": "2025-01-01T00:00:00Z"
    }
  ],
  "limit": 50,
  "next_cursor": null
}
```

#### Create Product

**Endpoint:** `POST /api/v1/products`

**Request Body:**

```json
{
  "name": "My Product",
  "slug": "my-product",
  "version": "1.0.0",
  "description": "Product description",
  "require_gpv": false
}
```

`name`, `slug` and `version` are required. `require_gpv` (bool, defaults to
`false`) toggles whether the product requires a Geometric Proof Vector as a
second proof factor at validation time. Optional too: `key_slug`, the short code
carried by licence keys (default: the slug), and `issues_key` (default `true`;
`false` sells a usage right instead of a key). A tenant at its product cap gets
409 `catalogue_full`.

**Response (201 Created):** the product object, as in the list above.

#### Get Product

**Endpoint:** `GET /api/v1/products/{id}`

**Response (200 OK):** the product object.

#### Update Product

**Endpoint:** `PATCH /api/v1/products/{id}`

Any of `name`, `description`, `require_gpv`, `key_slug`, with an admin key or
the product's own product key.

**`is_active`** switches the product on or off, and needs an admin key. It is
the flag the billing kill-switch uses when a publisher stops paying, so the
product's own key gets `403` for it and nothing changes. An admin key
restricted to a tenant (bound to one, or sending `X-Act-As-Tenant`) must be the
product owner's, and may not switch back on a product the billing kill-switch
turned off: that comes back when the subscription is paid, or by an admin key
restricted to no tenant. A change made here replaces the billing switch's: the
next payment no longer restores a product switched off by hand.

**`tenant_id`** moves the product to another owner and needs more: an
admin-tier key that is restricted to no tenant. A product key, a tenant-bound
key and an admin sending `X-Act-As-Tenant` all get `403` for it, and nothing
changes.

**`packages`** replaces the Python distributions this product's licences may
install from the private package index, for example
`{"packages": ["acme-reports-pro"]}`. Names are stored PEP
503-normalised (`Acme_Reports.X` is `acme-reports-x`), each once; `[]` takes every
package off sale. Two products may list the same package, and a licence for
either opens it. It needs the same key as `tenant_id`, because a name written
here opens the index to the product's licences; anything else gets `403`. A
name pip would refuse gets `400`.

`GET /api/v1/packages` is what the index's gateway reads, with the same key:
`{"packages": {"acme-reports-pro": ["acme", "acme-critical"]}}`,
each package with the slugs of the active products that list it. The gateway
reads it again within a minute, so a package put on sale here is served with no
deployment.

### Plans

Plans hold both *commercial identity* (price, max_devices, max_api_calls)
and an opaque per-product `metadata` JSONB blob.  The metadata shape is
defined by the product's own gateway, which publishes a JSON Schema for it
(below), typically when it starts.

Sawabona validates inbound `metadata` against the latest published
schema for the product and rejects with HTTP 422 on mismatch.  Every
write to `metadata` appends a row to `plan_revisions` (event-sourced
audit chain).

#### Publish plan-schema

**Endpoint:** `PUT /api/v1/products/{slug}/plan-schema`

Gateway publishes its Pydantic-derived JSON Schema for plan metadata.
Idempotent on the same `(schema_version, schema_json)`; returns 409
when a different shape is posted under an existing `schema_version`
(gateways MUST bump `schema_version` on breaking changes).

**Request Body:**

```json
{
  "schema_version": 1,
  "schema_json": { "$schema": "...", "type": "object", "...": "..." }
}
```

**Responses:**
- `201 Created` — schema stored.
- `200 OK` — idempotent re-publish (schema unchanged).
- `409 Conflict` — different shape under same version.

#### Create Plan

**Endpoint:** `POST /api/v1/plans`

**Request Body:**

```json
{
  "product_id": "uuid",
  "name": "Professional",
  "slug": "professional",
  "tier": "tier2",
  "price_monthly": 9999,
  "price_annual": 99999,
  "max_devices": 10,
  "max_api_calls": 100000,
  "description": "Professional plan",
  "metadata": {
    "schema_version": 1,
    "feature_flags": { "analytics": true, "byok": false },
    "monthly_action_quota": 10000
  }
}
```

`name`, `product_id`, `tier` and `price_monthly` are required; prices are in
minor units. `slug` defaults to `tier` when omitted.  `metadata` defaults to `{}`.
When `metadata` is non-empty, a JSON Schema must already be published
for the product (otherwise 422). Also optional: `features` (the flags
`/validate` returns), `lease_ttl_secs` (makes the plan floating) and
`device_capped` (default `true`). A product at its plan cap gets 409
`catalogue_full`.

**Response (201 Created):** Returns the created plan object.

#### Update Plan

**Endpoint:** `PATCH /api/v1/plans/{id}`

Updates any subset of mutable fields.  When `metadata` is provided it
is validated against the latest published schema and a new
`plan_revisions` row is appended.

#### Get Plan by ID

**Endpoint:** `GET /api/v1/plans/{id}`

**Response (200 OK):** Returns the plan object.

#### Get Plan by canonical (product_slug, plan_slug)

**Endpoint:** `GET /api/v1/products/{slug}/plans/{plan_slug}`

How a gateway reads a plan by the names it knows, without holding ids.

#### List Plans for Product

**Endpoint:** `GET /api/v1/products/{product_id}/plans`

**Response (200 OK):** `{"items": [plan, …], "limit": 50, "next_cursor": …}`,
paginated like the product list.

#### List Plan Revisions (audit)

**Endpoint:** `GET /api/v1/plans/{id}/revisions`

**Response (200 OK):** `{"items": [revision, …], "limit": 50, "next_cursor": …}`,
oldest first, paginated with `?limit=` (default 50, at most 200) and
`?cursor=`. Each revision carries `id`, `plan_id`, `schema_version`,
`metadata`, `actor_api_key_hash` and `created_at`.

### Licenses

Two views of the same licences. The `/api/v1/licenses` routes answer for the
licence's **holder** (`tenant_id` on the licence). The `/api/v1/issuer/licenses`
routes answer for the **vendor** whose product it is, whoever holds it — on a
sale the holder is the buyer, so this is where a vendor finds what it sold.

#### Create License

**Endpoint:** `POST /api/v1/licenses`

**Authentication:** `Authorization: ApiKey <key>`

The server auto-generates a cryptographically secure license key from the
product slug and configured key format.

**Whose products.** A caller restricted to one tenant — a tenant-bound key, or
`X-Act-As-Tenant` — issues licences only for that tenant's own products;
another vendor's product answers `403` and nothing is written. An unrestricted
caller issues for any product, for the tenant it names in `X-Tenant-Id`. A
product key issues for its own products, for any tenant it acts as.

**The key's environment is the credential's.** A test key mints a `_test_` key
on a row stored as `test`, and a live key a `_live_` one stored as `live`,
whatever environment the engine itself runs in.

**Request Body:**

```json
{
  "product_id": "uuid",
  "plan_id": "uuid",
  "max_activations": 5,
  "duration_days": 365,
  "scope": ["healthcare"],
  "metadata": {"application": "Payroll 2026"},
  "quantity": 50
}
```

`product_id`, `plan_id`, `max_activations` (1–10000) and `duration_days`
(1–36500) are required. `device_capped` (default `true`) set to `false` makes a
licence that never registers a device; `pending: true` mints it
`pending_activation`.

**`scope`** (optional) says what of the product the licence covers, in the
vendor's own words. Omitted or empty means the whole product. Each word is 1 to
64 characters of `a-z`, `0-9`, `_` and `-`, starting with a letter or a digit,
and a licence holds at most 32; anything else answers `400` and nothing is
written. The engine gives the words no meaning. It stores them sorted without
repeats, returns them on the licence, and signs them into the
[offline token](#offline-token), where the vendor's software decides what each
one opens. A scope is fixed at issue: to cover more, issue a second licence.

**`metadata`** (optional) holds facts about the licence in the vendor's words,
such as the name of the application a licence is sold for. At most 32 entries;
each name is spelled like a scope word, each value is 1 to 256 characters with
no control character. **`quantity`** (optional) is how many of the vendor's
unit were bought — committers, seats, projects — at least 1. The engine reads
neither: it returns both on the licence, carries them through reissue,
rotation and transfer, and signs them into the offline token. These are the
industry's two other licence fields beside what a licence opens: a free
vendor field (Keygen's `metadata`, FlexNet's `VENDOR_STRING`) and a count
(FlexNet's per-feature count). Fixed at issue; anything else answers `400`.

**Response (201 Created):**

```json
{
  "id": "uuid",
  "key": "saw_default-tenant_acme_live_a1b2c3d4e5f6a7b8c9d0_f0e1",
  "key_hash": "sha256-hex",
  "status": "active",
  "is_active": true,
  "current_activations": 0,
  "max_activations": 5,
  "device_capped": true,
  "scope": ["healthcare"],
  "metadata": {"application": "Payroll 2026"},
  "quantity": 50,
  "product_id": "uuid",
  "tenant_id": "default-tenant",
  "require_gpv": false,
  "environment": "live",
  "issued_at": "2026-11-01T10:00:00Z",
  "expires_at": "2027-11-01T10:00:00Z",
  "plan_id": "uuid",
  "plan_slug": null,
  "plan_name": null
}
```

`key` is the plaintext, returned **once**: only on this answer and on rotate,
reissue and transfer. Every other read returns `key_hash` alone. `plan_slug`
and `plan_name` are filled by the list routes (`GET /api/v1/licenses`,
`GET /api/v1/issuer/licenses`) and are `null` on the routes that return a
single licence.

#### Get License by ID

**Endpoint:** `GET /api/v1/licenses/{id}`

**Response (200 OK):** Same structure as Create License response, without
`key`.

#### Get License by Key

**Endpoint:** `POST /api/v1/licenses/key/lookup` with `{"license_key": "..."}`
— in the body, never in the URL.

**Response (200 OK):** Same structure as Create License response (without
`key`), plus `product_slug` and `product_active`.

- **`is_active` is the effective answer.** It is `false` when the licence is
  not usable OR its product is switched off; `product_active` says which. The
  package gate reads `is_active`, so a switched-off product installs nothing.
- **Tenant scope:** like the by-id reads, this enforces tenant ownership. A
  tenant-bound API key may only look up its own tenant's licenses by key — a key
  belonging to another tenant returns `403`. An unrestricted key (an
  operator, or a gateway serving every tenant) is unaffected.

#### Rotate License

**Endpoint:** `POST /api/v1/licenses/{id}/rotate` — no body.

Replaces the licence's KEY and nothing else. The answer is the licence, with
the new key in `key`, **once**; the old key stops validating at once.

- **Same licence.** Same `id`, `expires_at`, plan, `environment`,
  `device_capped`, `scope`, `max_activations`, activations and devices, and the same
  subscription keeps billing it. A short licence keeps its short term. Use this,
  not a fresh `POST /api/v1/licenses`, to give a customer a new key: a fresh
  licence starts a new term on whatever plan the caller names.
- **The key's environment is the licence's own**, never the server's.
- **Refused with 409** when the licence is not usable, with the `reason`
  `/validate` would give: `license_revoked`, `license_suspended`,
  `license_pending_activation` or `license_expired`. Nothing changes.
- The status and expiry are re-read under the row lock revoke and transfer
  take, so a revocation that commits first is always seen.
- Authorization: a tenant-bound key rotates its own tenant's licences; a
  product key, its own products'.

#### Reissue License

**Endpoint:** `POST /api/v1/licenses/{id}/reissue`, body optional:
`{"pending": true}` (the default).

Issues a **new** licence on the exact terms of `{id}`, and leaves `{id}` as it
is. This is the first step of replacing a key in two steps — mint the
replacement, deliver it, then switch it on (`POST /licenses/{new}/activate`)
and retire the old one (`POST /licenses/{id}/revoke`). Use it instead of a
fresh `POST /api/v1/licenses`, which starts a new term on whatever plan and
duration the caller names.

- **Copied from the source, read under its row lock:** tenant, product, plan,
  `expires_at` to the second, `environment` (and the key's segment),
  `device_capped`, `scope`, `max_activations`, and the subscription and purchase that
  pay for it — so a cancellation or a refund reaches the replacement too.
- **`pending: true`** mints it `pending_activation`: it validates nothing
  until activated. `pending: false` mints it active at once.
- **201** with the new licence; its key is in `key`, **once**.
- **409** when the source cannot be copied, with `reason`
  `license_revoked`, `license_suspended`, `license_pending_activation`,
  `license_expired` or `product_deactivated`. Nothing is written.
- Authorization: as rotate — a tenant-bound key reissues its own tenant's
  licences, a product key its own products'.

#### Revoke License

**Endpoint:** `POST /api/v1/licenses/{id}/revoke`

**Response (200 OK):**

```json
{
  "message": "License revoked successfully"
}
```

#### Transfer License

**Endpoint:** `POST /api/v1/licenses/{id}/transfer`

Body: `{"to_tenant_id": "...", "reason": "..."}`. Revokes the source licence and
issues a new one, with a new key returned once, to the destination tenant.

Needs an admin-tier key **that is not restricted to one tenant**. A transfer
takes from one tenant and gives to another, so an admin key bound to a tenant,
or one sending `X-Act-As-Tenant`, gets `403` and nothing changes.

#### Licences Issued on Your Products

**Endpoints:**

- `GET /api/v1/issuer/licenses?status=&state=&limit=&cursor=` — same answer
  as `GET /api/v1/licenses` (`items`, `total`, `limit`, `next_cursor`).
  `total` counts every licence matching the filters.
  - `status` filters on the **stored** status. A licence past its expiry keeps
    `active` there, and so does every licence of a product that is switched
    off.
  - `state=usable` keeps only the licences that would validate now: status
    active, not past `expires_at`, and a product that is switched on.
    `?state=usable&limit=1` is the count to bill or meter on. Any other value
    of `state` answers `400`.
- `GET /api/v1/issuer/licenses/{id}` — one licence, with `product_slug`.
- `GET /api/v1/issuer/licenses/{id}/devices` — the devices the licence is
  activated on, read only, with less detail than the holder sees (see
  [List Devices for a Licence You Sold](#list-devices-for-a-licence-you-sold)).
- `POST /api/v1/issuer/licenses/{id}/revoke` — the same revocation as
  `/licenses/{id}/revoke`, recorded and announced as `license.revoked`.

**Whose licences.** The vendor is the tenant the caller is restricted to (a
tenant-bound key, or `X-Act-As-Tenant`), else the one it names in
`X-Tenant-Id`. A licence counts when its product belongs to that vendor
(`products.tenant_id`). For a restricted caller, a licence on another vendor's
product answers `403`. A product key sees its own products only.

#### Offline Token

**Endpoint:** `POST /api/v1/licenses/{id}/offline-token?ttl_days=N`

A signed token the customer's software checks with no network. `ttl_days` is
1 to 3650 (default 90). The answer is `{schema_version, payload_b64,
signature, kid}`, signed with the same key as `/validate` for that product: the
product owner's registered key, or else the engine's catalogue key. `kid` names
it.

- **The payload** carries `token_type` (`offline_license_token_v1`),
  `license_id`, `license_key_hash`, `tenant_id`, `product_slug`, `plan_slug`,
  `tier`, `issued_at`, `expires_at`, and `scope`, `metadata` and `quantity`
  when the licence has them. A licence covering the whole product carries no
  `scope` field, one with no facts no `metadata`, one selling no units no
  `quantity`.
- **`max_activations`** is the licence's machine ceiling, the "Max activations"
  the engine counts activations against: a whole number from 1 to 2³¹−1. It
  is written for every licence with `device_capped` true, whichever way it was
  issued (API, CLI, console, purchase), and left out for a licence with
  `device_capped` false, which counts no machine. A token without it states no
  ceiling, as every token issued before the field did; the product decides
  what that means. Any other value makes the token unreadable
  (`offline_token_unreadable`).
- **Refused for a licence that is not active**, with 400 and the `reason`
  `/validate` would give: `license_revoked`, `license_suspended`,
  `license_pending_activation` or `license_expired`
  (see [Refusal codes](REFUSAL-CODES.md)).
- **Never longer than the licence.** The token's `expires_at` is the earlier
  of `ttl_days` from now and the licence's own `expires_at`.
- The status is read under the same lock revoke, rotate and transfer take, so a
  revocation that committed first is always seen.
- Each token issued leaves an `offline_token` row in the licence audit trail. A
  refused request leaves none.
- **Reading it.** The Python and Rust SDKs verify it with no network:
  `verify_offline_token(envelope, keys, product_slug, now)`, with the keys
  pinned in code. A refusal carries one of seven `reason` codes,
  `offline_token_unreadable`, `_unknown_key`, `_signature_invalid`,
  `_unsupported`, `_wrong_product`, `_not_yet_valid` and `_expired`, and a
  token is accepted from `issued_at` minus 300 seconds. Each SDK's README
  documents it; [`offline_token_kat.json`](../security/offline_token_kat.json)
  is the test every verifier passes, and the engine re-signs it.

#### Offline Token, by its Holder

**Endpoint:** `POST /api/v1/licenses/self/offline-token`

The same token, fetched by whoever holds the licence key, so a machine that can
reach the engine renews its own before the last one ends. No API key: the
licence key in the body is the credential, as on `/validate`.

```json
{"license_key": "...", "ttl_days": 30}
```

- **Off unless the plan allows it.** The plan's
  `metadata.offline_self_service_days` turns it on and is the longest token a
  holder may ask for, capped at 90. Without it the answer is 403
  `offline_self_service_off`. A token works without counting machines, so a
  product sold per seat leaves this off. A product that requires GPV on
  `/validate` is refused the same way, whatever its plan says: a token on the
  key alone would skip the second factor.
- `ttl_days` defaults to the plan's maximum. Everything else is as above: the
  same envelope, the same refusals, never longer than the licence.
- A key that matches nothing answers 404 `license_not_found`, and so does a key
  replaced by a rotation.
- Each token leaves an `offline_token` row marked `self-service` in the audit
  trail.

#### Claim the Pending Key

**Endpoint:** `POST /api/v1/licenses/{id}/pending-key`

Returns `{"key": "…"}`: the plaintext of a key minted by a payment, **once**.
**POST only**: the call spends the key, and no GET is routed, so a GET answers
404, the same status as "no key pending".

Two parties may claim it: the licence's holder and the owner of the licence's
product (a vendor delivering a key it sold), each with its own API key.

### Signing Keys

**Endpoints:** `GET`, `PUT`, `DELETE /api/v1/admin/signing-key/tenants/{tenant}`,
with an admin-tier API key. An admin key restricted to another tenant (bound,
or sending `X-Act-As-Tenant`) gets `403`. A product key gets `403` whatever
tenant it names: `X-Act-As-Tenant` is the caller's own choice and grants
nothing.

A tenant that sells products can sign their entitlements with its own Ed25519
key instead of the engine's.

- `GET` says which key signs: `signed_by` is `tenant` (with `kid` and
  `public_key_b64`) or `engine`.
- `PUT` takes `{"kid": "...", "secret_seed_b64": "..."}`. Leave out
  `secret_seed_b64` and the engine generates one and returns it **in this
  response only**. Set `"omit_secret_seed": true` to generate and store the
  key without returning its seed.
- `PUT /api/v1/admin/signing-key/tenants/{tenant}/managed` accepts `kid`,
  optional `secret_seed_b64`, and optional `replace` (default false). It
  never returns a seed and atomically refuses an existing key unless `replace`
  is true.
- `DELETE` goes back to the engine's key. What was already issued stays
  verifiable: each envelope carries the `kid` that signed it.

The key signs what the tenant's software checks for any of its **products**,
whoever holds the licence: the entitlement `/validate` returns and the offline
token. Package entitlements are not affected: the gateway checks them, and they
are always signed with the engine's catalogue key.

### Devices

#### List Devices for License

**Endpoint:** `GET /api/v1/licenses/{license_id}/devices`

**Auth:** an API key, or the licence's own token (`Bearer`). Either way the
caller must hold the licence: the licence's tenant, and for a licence token that
licence and no other.

**Response (200 OK):** Array of device objects.

#### List Devices for a Licence You Sold

**Endpoint:** `GET /api/v1/issuer/licenses/{id}/devices`

**Auth:** an API key (`Authorization: ApiKey`); a licence token is refused.
The caller is the licence's **vendor**, under the same rule as
`GET /api/v1/issuer/licenses/{id}`: a licence on another vendor's product
answers `403`, an unknown id `404`. Read only — releasing a device stays with
the holder.

**Response (200 OK):** an array of device objects, **minimised**. These are
your buyer's machines, so you get what you need to see how a licence is used
and nothing that identifies a person or a machine:

```json
[{
  "id": "uuid",
  "license_id": "uuid",
  "device_ref": "3f9a0c1d2b4e5f60",
  "device_type": "desktop",
  "os": "linux",
  "is_active": true,
  "last_seen_at": "2026-10-04",
  "created_at": "2026-09-12"
}]
```

- `device_ref` tells devices apart, so you can count them. It is the first 16
  hex characters of SHA-256(`<your tenant>:<fingerprint>`): the same machine
  keeps the same reference for you, and gets a different one for any other
  vendor, so two vendors cannot match up the same machine.
- `last_seen_at` and `created_at` are the day only (`YYYY-MM-DD`, UTC).
- **Left out on purpose:** `name` (free text, often a person's name or a
  hostname), the raw `fingerprint`, `os_version` and the IP address. The holder
  still sees them on `GET /api/v1/licenses/{license_id}/devices`.

#### Deactivate Device

**Endpoint:** `POST /api/v1/devices/{id}/deactivate`

**Auth:** an API key of the licence's holder (`Authorization: ApiKey`). A
licence token is refused here: this is the operator's seat release, and it
charges no transfer allowance. A licence holder frees its own seat with `POST
/api/v1/licenses/self/devices/release`, which does. The vendor that sold the
licence cannot call it either — the check is on the holder.

**Response (200 OK):**

```json
{
  "message": "Device deactivated successfully",
  "device_id": "uuid"
}
```

#### Delete Device

**Endpoint:** `DELETE /api/v1/devices/{id}`

**Auth:** same as deactivate — an API key of the licence's holder; a licence
token is refused.

**Response (200 OK):**

```json
{
  "message": "Device deleted successfully",
  "device_id": "uuid"
}
```

### Usage Tracking

#### Track Usage

**Endpoint:** `POST /api/v1/licenses/usage`

**Auth:** `Authorization: Bearer <token from /validate>`. The licence is the
token's; no key travels in the request.

**Request Body:**

```json
{
  "units": 1,
  "event_type": "api_calls",
  "idempotency_key": "one-stable-key-per-buffered-event"
}
```

**Response (200 OK):**

```json
{
  "status": "ok",
  "message": "Tracked 1 api_calls event(s)",
  "current_usage": 1234,
  "usage_limit": 10000
}
```

**Allowance used up (429, `reason: quota_exhausted`):**

```json
{
  "error": "rate_limited",
  "message": "Usage quota exhausted for the current billing period: 10000 used of 10000 allowed (requested +1). This event will not be counted; the allowance resets at 2026-11-01T00:00:00Z.",
  "status": 429,
  "reason": "quota_exhausted",
  "resets_at": "2026-11-01T00:00:00Z"
}
```

Nothing was counted. **This is permanent for that event — drop it.** Sending it
again cannot succeed in this period, and sent after `resets_at` it would be
charged to the next period's allowance, which it was never part of. There is
no `Retry-After`. A replay with the same `idempotency_key` gets this same
refusal back.

A `429` **without** `reason` is the engine's request throttle: the event was
not looked at, and it is worth sending again later.

### Webhooks

#### Handle Payment Webhook

**Endpoint:** `POST /api/v1/webhooks/{provider}`

**Auth:** public route — no API key. Authenticity is established by the
provider's webhook **signature**, verified per provider before processing (see
each `payment-*` crate). Every shipped provider has a documented, reproducible
signature scheme: Stripe (HMAC over `{t}.{payload}` + replay tolerance),
Paddle (HMAC over `{ts}:{payload}` + replay tolerance),
Flutterwave (`verif-hash` shared-secret compare), pawaPay (HTTP message
signature checked against pawaPay's public key). PayPal is verified by PayPal
itself: the transmission headers and the webhook id are sent back to its
verification endpoint. Mollie is the exception and deliberately so: it sends no
signature, and the payment is read back over an authenticated call instead —
see [Payments](../payments.md).

Supported providers: `stripe`, `flutterwave`, `paypal`, `paddle`, `mollie`,
`pawapay` — each only when the engine was built with it and
`SAWABONA_PAYMENT_PROVIDERS` names it.

### `X-Act-As-Tenant` — a caller restricting itself

Ownership is enforced from the API key's tenant binding. A trusted gateway's key
is deliberately UNBOUND because it multiplexes every tenant — so it has no scope,
and every ownership check passes. Right for the engine owner's own console;
wrong for a gateway serving one ISV's session, which would hand that ISV the
whole catalogue.

Send `X-Act-As-Tenant: <tenant>` and the engine treats the request as bound to
that tenant for its whole lifetime.

**It narrows and never widens.** It grants nothing — anyone who can set it
already holds a key reaching every tenant. What it does is make the engine
ENFORCE, so a gateway's own decision about whose session this is becomes
something the engine acts on. A key that is already bound may only restate its
own tenant; asking to act as another is `403`.

### Putting a price on sale, changing it, and taking it off

**Endpoint:** `PUT /api/v1/admin/products/{product}/prices`

The step between "I created a price at my provider" and "my customers can buy
it". `provider` is required — the engine privileges none, so there is none to
assume, and a price filed under the wrong provider is a payment that cannot be
resolved back to a plan.

```json
{"provider": "paddle", "plan": "tier2",
 "price_id": "pri_01h...", "billing_interval": "month"}
```

Three outcomes, in `status`:

| `status` | what happened |
|---|---|
| `mapped` | the plan had no price at this cadence; it does now |
| `already_mapped` | this exact price was already mapped; nothing changed |
| `repriced` | the plan already sold at this cadence, and this price replaces the old one |

**A reprice names the price it retired**, in `retired_price_id`. That row stays,
and it has to: a renewal resolves through the price the subscriber BOUGHT at, so
deleting it would stop their licence being extended with no error anywhere. It
leaves the catalogue immediately — a new buyer is only ever offered the current
price — and becomes deletable once nobody renews through that provider on that
product.

A provider whose prices carry their own amount (Mollie, pawaPay — they have no
price object, so the identifier is one you choose) takes `amount_minor` and
`currency`. Correcting the amount on a prepaid price also answers `repriced`.

**Endpoint:** `PATCH /api/v1/admin/products/{product}/prices?provider=…[&price_id=…]`

Takes a price off sale without putting another in its place — *"we no longer
sell through this provider"*. Without `price_id`, every current mapping that
provider holds for the product is withdrawn, which is the operation an operator
actually performs.

**The rows are kept.** A renewal resolves through the price the subscriber
BOUGHT at, so a withdrawn row keeps extending their licence. Removing it is the
separate act below.

The answer says what is left on sale, per provider, because a plan with no
current price cannot be bought and that is a thing to be told:

```json
{"status": "withdrawn", "provider": "stripe", "retired": 6, "rows_kept": true,
 "still_on_sale": [{"provider": "paddle", "prices": 5}]}
```

**Endpoint:** `DELETE /api/v1/admin/products/{product}/prices?provider=…&price_id=…`

Removes a retired mapping. Refused with `price_still_sellable` while it is what
a new buyer is offered — withdraw it with `PATCH` first — and with
`price_still_renewing` while anyone subscribes through that provider on that
product. See [REFUSAL-CODES.md](REFUSAL-CODES.md).

**One subscription, one price, whatever the provider.** A SUBSCRIPTION line's
amount comes from the plan, not from the mapping, so two providers cannot quote
two different figures for the same subscription. That is deliberate: letting it
drift gives one plan several prices depending on which checkout a buyer reaches,
and the page can then be right about none of them.

**A second tariff is a different sale shape, not a second price.** A provider
that owns no price object is TOLD an amount and a currency, which live on the
mapping, and what it sells is a PREPAID PERIOD — paid once, expiring, with no
renewal. That is the prepaid market: mobile money in West Africa, and the same
shape in Latin America and parts of Asia. It is not a payment-method choice
beside the subscription, it is a different commitment, and a page that puts the
two in one column says something untrue about both.

**What the listing tells you about a row**, and why it has to: `offer_product_id`
names what is actually for sale, which is not always this product — one price
mapped to several products is a bundle, one payment and a licence per member, so
a row whose offer is another product is this product sold INSIDE something else.
`provider_account` says whose credentials collect; a read matches it exactly, so
a row on another account resolves for nobody. Without those two fields, two rows
look identical while belonging to two different offers, and nobody can tell what
removing one would take with it.

### Payment Administration

The engine owner's own provider accounts. These routes need an engine-operator
key (admin-tier, restricted to no tenant and no product); an ISV's own account
is under `/api/v1/admin/payments/tenants/{tenant}/{provider}` below.

#### List Providers

**Endpoint:** `GET /api/v1/admin/payments/providers`

#### Get Provider

**Endpoint:** `GET /api/v1/admin/payments/providers/{provider}`

#### Get a Tenant's Provider

**Endpoint:** `GET /api/v1/admin/payments/tenants/{tenant}/{provider}`

What an ISV's own payment account for one provider looks like, with every secret
reduced to whether it is set:

```json
{
  "tenant": "acme",
  "provider": "mollie",
  "enabled": true,
  "has_secret_key": true,
  "webhook_configured": false,
  "notification_url": "https://example.com/hooks/mollie",
  "callback_confirmed_url": null,
  "created_at": "2026-10-01T09:00:00Z",
  "updated_at": "2026-10-04T15:30:00Z"
}
```

No key or signing secret is returned, encrypted or otherwise. Admin-tier key
only, like every `/admin/payments/tenants/…` and `/admin/branding/tenants/…`
route: a product key gets `403` even when it names the tenant in
`X-Act-As-Tenant`, and so does an admin key restricted to another tenant. `404` when the tenant has not configured that provider — the
engine owner's own configuration is never returned here.

#### Update Provider

**Endpoint:** `PUT /api/v1/admin/payments/providers/{provider}`

#### Test Provider Health

**Endpoint:** `POST /api/v1/admin/payments/providers/{provider}/test`

#### Refund Queue

Purchases that were paid for and could not be delivered. The engine never moves
money; this is the list of what a person has to refund at the provider.

**Endpoint:** `GET /api/v1/admin/refund-queue?limit=50&offset=0`

Two sections:

- `items` — purchases this engine recognises. Each row carries the amount, the
  currency, the tenant, what was bought, and why it could not be delivered.
- `unexplained_payments` — money taken against a checkout this engine cannot
  match: an unknown reference, one belonging to another provider, one that
  cannot be read. Each row names the provider and its event id, which is what
  you type into that provider's dashboard to find the payment.

An empty list is the normal state for both.

**A key bound to a tenant sees only that tenant's rows**, and never the
unexplained payments — nothing says whose those are. The engine operator's own
key is bound to no tenant and sees everything.

Checkouts that failed before the customer ever saw a payment page are not here:
nobody paid for those.

#### Record a Refund

**Endpoint:** `POST /api/v1/admin/refund-queue/{intent_id}/refunded`

```json
{ "refund_reference": "re_1ABC..." }
```

The provider's own reference for the refund, so the claim can be checked later.
The row leaves the queue and keeps its history. A second refund on the same debt
is refused — one of the two references would be wrong, and overwriting hides
which. A debt belonging to another tenant is refused the same way one that does
not exist is.

#### Close an Unexplained Payment

**Endpoint:** `POST /api/v1/admin/refund-queue/incidents/{incident_id}/resolved`

```json
{ "refund_reference": "re_1ABC..." }
```

Engine-operator key only. Use it once the payment has been dealt with at the
provider, with whatever reference records what was done.

### Managing a subscription that already exists

Two routes act on a subscription a customer already pays: the provider's
billing portal, and a plan change from inside the product. Both answer the same
two questions the same way before they do anything.

**Which subscription.** The newest one the request may reach — searched across
licence purchases *and* keyless (usage-right) purchases, so a SaaS product with
no licence key is found too. A key bound to a tenant may only name that tenant
(403 `tenant_not_allowed`). A key confined to products, or to the test or live
environment, only sees subscriptions inside that scope: a subscription outside
it is simply not found, so the answer is 404, not the newest subscription of
another product.

**Which account.** The provider runs on the payment account recorded on the
subscription when it was sold — never on whatever account would collect today,
and never falling back to the engine owner's. Only that account can see the
subscription. If it is no longer configured or is disabled, the answer is 503
with a `provider_*` reason; if the subscription predates account recording
(`@legacy` / `@unreconciled`), 409 `account_unreconciled` until an operator
reconciles it.

#### Open the Billing Portal

**Endpoint:** `POST /api/v1/billing-portal`

```json
{ "tenant": "acme", "return_url": "https://app.example/settings", "provider": "stripe" }
```

`provider` defaults to `stripe`. Answers `{"portal_url": "https://..."}`.

| status | when |
|---|---|
| 200 | Portal session opened |
| 400 | Unknown provider, or an empty `tenant` / `return_url` |
| 403 | `tenant_not_allowed` |
| 404 | `no_subscription` — no subscription this request may manage |
| 409 | `account_unreconciled` |
| 502 | The provider could not resolve the customer, or refused the portal |
| 503 | `provider_not_configured` / `provider_disabled` / `provider_unavailable` |

#### Change Plan

**Endpoint:** `POST /api/v1/subscription/plan`

```json
{ "tenant": "acme", "plan_slug": "pro", "billing_interval": "monthly", "provider": "stripe" }
```

- `plan_slug` names a plan **of the subscribed product**; a slug from another
  product reads as unknown.
- `billing_interval` says which of the plan's prices to move onto; it does not
  change the cadence. Defaults to `monthly`. Accepted, case-insensitive:
  `monthly` or `month`, `annual`, `yearly` or `year`. The catalogue stores
  `month` / `year`; the route translates. Anything else is 400
  `unknown_interval`.
- `provider` defaults to `stripe`.

The direction is decided on the amounts, never on the request: more money is an
upgrade, billed **immediately**; the same or less takes effect **at renewal**. A
current plan that cannot be read is treated as a downgrade. The route writes no
licence: the licence moves when the provider's invoice for the new price is paid,
through the webhook path.

```json
{ "from_plan": "<current plan id>", "to_plan": "pro", "effective": "immediately", "effective_at": "2026-11-05T10:00:00Z" }
```

`from_plan` is the current plan's **id** (empty when there is none); `to_plan`
is the target's slug. `effective` is `immediately` or `at_renewal`.

| status | `reason` |
|---|---|
| 400 | `unknown_provider`, `invalid_request`, `unknown_interval`, `unknown_plan`, `plan_not_offered`, `already_on_plan`, `plan_not_sellable` |
| 402 | `provider_refused` — the provider's own sentence is in `message` |
| 403 | `tenant_not_allowed` |
| 404 | `no_subscription` — buy the plan through a checkout instead |
| 409 | `account_unreconciled` |
| 501 | `provider_cannot_change_plan` — open the billing portal instead |
| 503 | `provider_*`, or `plan_lookup_failed` |

Ask `GET /api/v1/payment-capabilities` (`changes_plan_in_place`) before offering
the button.

Where `bills_plan_change_now` is `false` (Mollie: no proration), every move —
upgrades included — answers `effective: "at_renewal"`, with `effective_at` the
day of the next payment, which is the payment that moves the licence.

#### Subscription

The rest of a customer's "Plan & billing" page, answered the same way for every
provider. Call it from your server with your key; a browser never holds one.

**`GET /api/v1/subscription?tenant=acme&provider=mollie`**

```json
{
  "provider": "mollie", "plan_slug": "pro", "plan_name": "Pro",
  "status": "active", "renews": true, "current_period_end": "2027-01-13T00:00:00Z",
  "can_cancel": true, "can_resume": false, "can_change_plan": true,
  "plan_change_billed_now": false, "billing_portal": false, "can_reactivate": false
}
```

- Read from the provider each time — a customer may cancel on the provider's
  own page.
- `status`: `active`, `trialing`, `past_due`, `paused` (the customer paused
  it), `suspended` (the provider stopped it after failed payments — nothing is
  charged while it lasts), `incomplete`, `unpaid`, `canceling` (set to stop
  renewing, still paid for) or `canceled`.
- `can_reactivate`, `amount_due`, `currency`: `can_reactivate` is always
  present. On a `suspended` subscription whose provider can bring it back
  (`reactivates_suspended`; PayPal today), it is `true` and `amount_due` (minor
  units) with `currency` states the outstanding balance reactivating will
  charge **now**. `amount_due` and `currency` are absent when nothing is owed. `can_reactivate` is `false` whenever the balance
  could not be read: nothing is offered whose price nobody can state.
- `current_period_end`: the day it renews, or — when it does not — the day
  access ends, read from the licence.
- `can_*` come from what the provider can do (`cancels_at_period_end`,
  `resumes_cancellation`, `changes_plan_in_place` on
  `/api/v1/payment-capabilities`). Offer only what is `true`.

**`POST /api/v1/subscription/cancel`** — `{ "tenant": "acme", "provider": "mollie" }`

The customer's cancel. Renewals stop; access is kept to the end of the paid
period, and the renewal grace past it is withdrawn since no renewal is coming.
Nothing is refunded. Not `POST /api/v1/licenses/{id}/revoke`, which is the
vendor ending access now.

```json
{ "status": "canceling", "renews": false, "current_period_end": "2027-01-13T00:00:00Z" }
```

**`POST /api/v1/subscription/resume`** — same body. Takes the cancel back while
the paid period runs; the grace comes back. On Mollie a cancelled subscription
cannot be revived, so a new one is created on the same mandate, starting the
day the old one would have charged, and the licence is re-linked to it.

```json
{ "status": "active", "renews": true, "current_period_end": "2027-01-13T00:00:00Z" }
```

| status | `reason` |
|---|---|
| 400 | `unknown_provider`, `invalid_request` |
| 403 | `tenant_not_allowed` |
| 404 | `no_subscription` |
| 409 | `account_unreconciled`; on resume, `period_over` — buy again |
| 500 | `relink_failed` (resume) — renewing at the provider, licence not re-linked |
| 501 | `provider_cannot_cancel_at_period_end`, `provider_cannot_resume` |
| 502 | `provider_refused`, `provider_unreadable` (read) |
| 503 | `provider_*` |

**`POST /api/v1/subscription/reactivate`** —
`{ "tenant": "acme", "provider": "paypal", "amount_due": 2500, "currency": "EUR" }`

Brings back a subscription the provider **suspended** after failed payments,
at its owner's request. `amount_due` is the figure the customer was shown and
confirmed — the `amount_due` of the read, or `0` when it stated none — and it
is required: the engine charges that amount or nothing.

```json
{ "status": "reactivating", "amount_due": 2500, "currency": "EUR" }
```

`reactivating` means the provider was asked and accepted — **not** that access
is back. On PayPal the outstanding balance is collected first
(`capture_type: OUTSTANDING_BALANCE`) and the subscription activated only once
that collection is not declined; with nothing owed it is activated without a
charge. The route writes nothing to the licence. The licence returns when the
provider confirms the payment (`PAYMENT.SALE.COMPLETED`): the billing
suspension is lifted, the licence extended as a renewal extends it, and
`license.renewed` is announced with `reactivated: true`. PayPal's
`BILLING.SUBSCRIPTION.ACTIVATED` alone restores nothing — no money has moved.
Only a licence suspended by its subscription's ending is lifted; a revoked one
never is.

| status | `reason` |
|---|---|
| 400 | `unknown_provider`, `invalid_request` (`amount_due` negative, or above zero without a `currency`). A body with no `amount_due` at all is refused `400` with no `reason` |
| 402 | `payment_declined` — the provider declined the balance; nothing was reactivated |
| 403 | `tenant_not_allowed` |
| 404 | `no_subscription` |
| 409 | `account_unreconciled`; `not_suspended`; `amount_changed` — the balance is not the one confirmed (the new `amount_due` and `currency` are in the refusal: show them and ask again); `state_changed` — the provider's own re-check disagreed |
| 501 | `provider_cannot_reactivate` |
| 502 | `provider_unreadable`, `provider_refused` |
| 503 | `provider_*` |

##### Nothing is charged without the customer

The rule every billing route above keeps, and this one exists to keep:

- **Nothing is charged and nothing is reactivated without the customer's
  explicit confirmation.** A suspended subscription comes back only through
  `POST /api/v1/subscription/reactivate`, called by the customer's own page
  after it showed the amount. No job, sweep or retry of the engine calls it,
  and a test reads the engine's source to keep it that way.
- **The licence returns on a confirmed payment only** — the provider's own
  notification that the money moved, never the request, never an activation.
- **Provider dunning is not this.** The automatic retries a provider makes
  while a subscription is still active (PayPal: every 5 days, at most twice a
  cycle) are part of what the customer agreed to when they subscribed, and the
  engine leaves them alone. A subscription that is **suspended** or **stopped**
  is past them: it is never restarted, and never charged, on anyone's
  initiative but its owner's.

### Other routes

The remaining routes of the [endpoint summary](#endpoint-summary), in brief.
The OpenAPI document ([below](#openapi-contract)) has their full schemas.

**Catalogue and payment capabilities**

- `GET /api/v1/products/{product}/offers` — what a product is on sale as, read
  from its price mappings: `{product, offers, amounts_unavailable}`. `404` for
  an unknown product.
- `GET /api/v1/payment-capabilities?provider=…[&tenant=…]` — what the account
  that would collect can do (`changes_plan_in_place`, `bills_plan_change_now`,
  `meters_usage`, `cancels_at_period_end`, `resumes_cancellation`,
  `reactivates_suspended`, …). `503` with `provider_not_configured`,
  `provider_disabled` or `provider_unavailable` when that account cannot be
  used.
- `GET /api/v1/payment-providers` — the providers this engine can run:
  `{"providers": [{"provider", "needs_notification_url"}]}`.
- `GET /api/v1/products/{slug}/catalog-snapshot` — the product's plans, signed
  with Ed25519. Carries an `ETag`; a matching `If-None-Match` answers `304`.
  `401` without a valid read token when `SAWABONA_CATALOG__READ_TOKEN_REQUIRED`
  is on; `503` when no catalogue signing key is configured.
- `GET /api/v1/catalog/public-key` — the public key that signs the snapshots,
  for information only: a gateway pins its own copy.
- `GET`, `POST /api/v1/admin/read-tokens`, `DELETE /api/v1/admin/read-tokens/{id}`
  — the read tokens for the snapshot. `POST` takes `{name, description?,
  ttl_days?}` (1–3650) and returns the token **once** (`201`); `DELETE`
  answers `204` and is idempotent.

**Catalogue removal**

- `DELETE /api/v1/plans/{id}` — `204`; `409 plan_in_use` while anything points
  at the plan.
- `DELETE /api/v1/products/{id}` — `204`, with its plans, price and store
  mappings, plan schemas and webhook endpoints; `409 product_in_use` while a
  licence, a usage right or an open checkout points at it.

**Licences**

- `POST /api/v1/licenses/{id}/activate` — turns a `pending_activation` licence
  `active`. Idempotent on an active licence; `409` for a revoked, suspended or
  expired one.
- `POST /api/v1/licenses/package-entitlement` — a short-lived signed grant for
  the private package index, after the same challenge and proof as
  `/validate`. `503` when no catalogue signing key is configured.
- `POST /api/v1/licenses/self/devices/release` — a holder frees one of its own
  seats with the licence key in the body, charged against the plan's transfer
  allowance (`403` when it is used up).
- `GET /api/v1/products/{product_id}/audit` — the licence audit trail of one
  product, newest first.
- `GET /api/v1/audit/unresolved` and `/api/v1/audit/unresolved/summary` —
  licence-key attempts that matched nothing, raw and grouped by key and address.

**Usage rights and app stores**

- `GET /api/v1/usage-rights?tenant=…&product=…` — whether an account may use a
  product: `{tenant_id, product, environment, active, status, plan_id,
  expires_at, reason?}`, always `200` ([reasons](REFUSAL-CODES.md#a-different-question-get-apiv1usage-rights)).
- `POST /api/v1/store-purchases` — `{store, tenant, token, store_product_id?,
  signature?}`: an app presents a store purchase, the engine verifies it with
  the store and grants the right. `503` when that store is not configured.
- `POST /api/v1/store-notifications/{store}` — a store's server notification,
  authenticated by the store's own signature.
- `PUT /api/v1/admin/stores/{store}/products` — `{store_product_id, product,
  plan, billing_interval?, duration_days?}`: which plan a store product grants.

**Outgoing webhook endpoints**

- `POST /api/v1/webhook-endpoints` — `{product_id, url, event_types?, secret?,
  tenant_id?}`; `201` with the signing secret, shown **once**.
- `GET /api/v1/webhook-endpoints` — a product's endpoints, secrets left out,
  newest first with cursor pagination.
- `PATCH /api/v1/webhook-endpoints/{id}` — any of `event_types`, `is_active`,
  `url`, without changing the secret.
- `DELETE /api/v1/webhook-endpoints/{id}`, or
  `DELETE /api/v1/webhook-endpoints?product_id=…&url=…` — `204`.

**Usage billing**

- `POST /api/v1/subscription/usage` — `{tenant, meter, quantity, period,
  provider?, product?, subscription_ref?, block_size?}`: a measured quantity
  sent to the provider to invoice (`202`). `501 usage_not_metered` where the
  provider cannot bill usage.
- `POST /api/v1/subscription/usage/settle` — `{tenant, meter, period,
  immediate?, provider?, product?, subscription_ref?}`: bill the period now.
- `POST /api/v1/admin/usage-operations/{id}/resolve` — an operator records how
  an uncertain usage operation was reconciled at the provider.

**A tenant's own payment account and branding**

- `GET /api/v1/admin/payments/tenants/{tenant}` — which providers the tenant
  has configured, secrets left out.
- `PUT`, `DELETE /api/v1/admin/payments/tenants/{tenant}/{provider}` — store or
  remove the tenant's own credentials for one provider. Removed, its products
  settle into the engine owner's account again.
- `GET`, `PUT`, `DELETE /api/v1/admin/branding/tenants/{tenant}` — the key
  prefix and the name, support e-mail, logo and colour shown to the tenant's
  customers (`key_prefix`, `display_name`, `support_email`, `logo_url`,
  `primary_color`). `PUT` replaces the whole record; an empty answer means
  the engine's defaults.

**Operator queues**

- `GET /api/v1/admin/unattributed-licenses` — paid purchases that arrived
  without a tenant reference.
- `GET /api/v1/admin/unresolved-payments` — payments whose price matched no
  mapping; the provider keeps retrying until a mapping exists.

**Other**

- `GET /api/v1/tenant` — the tenant the request acts for:
  `{tenant_id, tenant_name}`.
- `POST /api/v1/webhooks/{provider}/t/{tenant}` — the payment webhook intake
  for a tenant collecting on its own provider account; the signature is
  checked with that tenant's secret.

---

## Geometric Proof Protocol

The Geometric Proof protocol provides cryptographic challenge-response authentication for enhanced security. It uses geometric transformations and invariant extraction to create unique, single-use challenges.

**Target sets:** each challenge draws its figure from one of three families
of 24 figures — the Greek letters ([GREEK-TARGETS.md](../targets/GREEK-TARGETS.md)),
the zodiac signs ([ZODIAC-TARGETS.md](../targets/ZODIAC-TARGETS.md)) and a set of
geometric forms. The family is derived from the bootstrap secret, not chosen by
configuration and not sent on the wire (see below).

### 1. Request Challenge

**Endpoint:** `POST /api/v1/geometric-proof/challenge`

**Request Body:**

```json
{
  "license_key": "saw_default-tenant_acme_live_a1b2c3d4e5f6a7b8c9d0_f0e1",
  "product_slug": "acme",
  "device_hash": "sha256-hex-of-device-fingerprint"
}
```

**Response (200 OK):**

```json
{
  "challenge_id": "chal_b4d6232342754d0d",
  "seed": 5678901,
  "ops": [
    { "op_type": "rotate", "params": { "angle": 90 } },
    { "op_type": "mirror_h", "params": {} },
    { "op_type": "translate", "params": { "dx": 1, "dy": 0, "dz": 0 } }
  ],
  "proof_version": 1,
  "expires_at": "2026-01-26T12:35:00+00:00",
  "require_gpv": false
}
```

Each op is a `{op_type, params}` object (`ChallengeResponse.ops` in
`sawabona-api/src/handlers/geometric_proof.rs`). `proof_version` is always `1`.

**The response does not name a figure family.** Which of the three the proof is
computed against is derived from the bootstrap secret, by the client and by the
server independently — a name on the wire told anyone reading it which
collection to look at. A client passes no target set anywhere: the kernel
derives it. **Each op's JSON serialization is canonical** (keys in
sorted order, compact separators) and the client must hash it **verbatim** when
computing the proof — re-encoding with different whitespace or key order changes
the proof.

### 2. Submit Proof

**Endpoint:** `POST /api/v1/geometric-proof/prove`

**Request Body:**

```json
{
  "challenge_id": "chal_b4d6232342754d0d",
  "proof_data": "base64-encoded-hmac-proof",
  "proof_version": 1
}
```

`gpv_proof` (base64) is added when the challenge said `require_gpv: true`;
`proof_version` defaults to `1`.

**Response (200 OK):**

```json
{
  "valid": true,
  "message": "Proof verified successfully"
}
```

## Error Handling

### Error Response Format

Every error the engine answers shares one shape (`ErrorResponse` in
`sawabona-api/src/error.rs`), whichever part of the engine refuses — including
a request body that is not valid JSON, misses a required field or has a field
outside its range, which is refused with `400` `bad_request` before any handler
runs:

```json
{
  "error": "not_found",
  "message": "Not Found: License not found",
  "status": 404
}
```

- `error` — a lowercase machine-readable type (see below).
- `message` — human-readable detail. Most errors without a `reason` prefix it
  with their category (`"Not Found: ..."`); a coded refusal, and the uncoded
  refusals of the payment routes, carry the sentence alone.
- `status` — the HTTP status code, duplicated in the body.
- `reason` — a stable code, present only on a coded refusal
  ([Refusal codes](REFUSAL-CODES.md)).
- `resets_at` — RFC 3339, present only on `quota_exhausted`.

A URL the router cannot read is refused the same way, before any handler
runs. A path parameter that is not a valid UUID (for example
`GET /api/v1/licenses/not-a-uuid`) answers `400` `bad_request` with the
`message` `"Bad Request: the request path is not valid: …"`, and a query
parameter of the wrong type answers `400` `bad_request` with
`"Bad Request: the query string is not valid: …"`. Neither carries a
`reason`.

A few refusals add a field beside the envelope, such as `amount_due` and
`currency` on `amount_changed`, or `event_id` on a payment-webhook refusal.
Branch on `reason` (or `status`), never on the text of `error` or `message`.

### Error Types

| `error`                 | HTTP status |
| ----------------------- | ----------- |
| `bad_request`           | 400         |
| `validation_error`      | 400         |
| `unauthorized`          | 401         |
| `payment_required`      | 402         |
| `forbidden`             | 403         |
| `not_found`             | 404         |
| `conflict`              | 409         |
| `unprocessable_entity`  | 422         |
| `rate_limited`          | 429         |
| `internal_error`        | 500         |
| `internal_server_error` | 500         |
| `not_implemented`       | 501         |
| `bad_gateway`           | 502         |
| `service_unavailable`   | 503         |

---

## Response Codes

| Code | Meaning                                              |
| ---- | ---------------------------------------------------- |
| 200  | OK - Request successful                              |
| 201  | Created - Resource created successfully              |
| 204  | No Content - Request successful, no response body    |
| 400  | Bad Request - Invalid request parameters             |
| 401  | Unauthorized - Missing or invalid authentication     |
| 402  | Payment Required - the provider refused a plan change |
| 403  | Forbidden - Insufficient permissions                 |
| 404  | Not Found - Resource not found                       |
| 409  | Conflict - the resource's state forbids the change   |
| 422  | Unprocessable Entity - Validation error              |
| 429  | Too Many Requests - Rate limit or usage quota        |
| 500  | Internal Server Error - Server error                 |
| 501  | Not Implemented - the provider cannot do this        |
| 502  | Bad Gateway - the payment provider failed            |
| 503  | Service Unavailable - Server temporarily unavailable |

---

## SDK Integration

The SDKs do the challenge and the proof for you ([SDK index](../SDKS.md)).
In Python:

```python
from sawabona_sdk import LicenseClient

client = LicenseClient(
    server_url="https://license.example.com",
    license_key="saw_default-tenant_myapp_live_a1b2c3d4e5f6a7b8c9d0_f0e1",
    product_slug="myapp",
)

# Validate license
result = client.validate()

# Check features
if client.has_feature("analytics"):
    enable_analytics()

# Track usage
client.track_usage("api_calls", quantity=1)
```

## OpenAPI Contract

The running engine serves its machine-readable OpenAPI 3.1 document at
`/api-docs/openapi.json`, **to an engine-operator key only by default**: an
admin API key with no tenant or product scope, sent as
`Authorization: ApiKey <key>`. Without a key the answer is `401`; a key that is
not admin, or an admin key scoped to a tenant or a product, gets `403`. The
document maps every route, `/admin` included, so a licensing engine does not
publish it unless its operator decides to.

```bash
curl -H "Authorization: ApiKey $SAWABONA_OPERATOR_KEY" \
  http://localhost:8000/api-docs/openapi.json
```

`SAWABONA_SERVER__PUBLIC_API_DOCS=true` publishes it to anyone and mounts
Swagger UI at `/swagger-ui/index.html` (the `swagger-ui` cargo feature, on by
default). Use it on a development engine, not on one others reach.

It is generated from `ApiDoc` in
`sawabona-api/src/routes.rs` and the `#[utoipa::path]` annotations on the
handlers.

The endpoint table above is checked against the router by HTTP method and path.
The **Auth** column describes authorization behavior and must be reviewed when
handler permissions change. Client generators must support OpenAPI 3.1,
including its nullable schema representation.
