# API Schemas

The request and response bodies of the most used routes, as the engine
(`sawabona-api`) serialises them. The authoritative, complete contract is the
OpenAPI 3.1 document the running engine serves at `/api-docs/openapi.json` to
an engine-operator key ([who may read it](API-REFERENCE.md#openapi-contract));
the [API Reference](API-REFERENCE.md)
describes each route, its authorisation and its refusals.

Conventions:

- Every route is under `/api/v1/`.
- Identifiers are UUIDs; timestamps are RFC 3339 in UTC.
- Prices are integers in minor units (cents).
- A field marked *optional* may be omitted from a request; in a response, a
  field documented as "absent when …" is left out of the JSON rather than sent
  as `null`.
- Requests are validated before anything is written. A body that is not valid
  JSON, misses a required field, or has a field outside its range answers `400`
  with the error envelope below (`"error": "bad_request"`). So does a path
  parameter that is not a valid UUID, or a query parameter of the wrong type.

---

## Products

### Create a product — `POST /api/v1/products`

```json
{
  "name": "My Product",          // 1–255 characters
  "slug": "my-product",          // 1–255 characters, globally unique
  "version": "1.0.0",            // 1–50 characters
  "key_slug": "myp",             // optional: short code carried by licence keys (default: the slug)
  "description": "…",            // optional, up to 1000 characters
  "require_gpv": false,          // optional, default false
  "issues_key": true             // optional, default true; false sells a usage right instead of a key
}
```

### Product — response of create, get, by-slug and patch

```json
{
  "id": "uuid",
  "tenant_id": "default-tenant",
  "name": "My Product",
  "description": "…",
  "slug": "my-product",
  "key_slug": "myp",
  "portal_configuration_id": null,
  "is_active": true,
  "version": "1.0.0",
  "require_gpv": false,
  "issues_key": true,
  "packages": [],
  "created_at": "2026-11-01T10:30:00Z",
  "updated_at": "2026-11-01T10:30:00Z"
}
```

### List products — `GET /api/v1/products?limit=&cursor=`

```json
{ "items": [ /* Product */ ], "limit": 50, "next_cursor": "opaque-or-null" }
```

`limit` defaults to 50 and is clamped to 1–200. Pass `next_cursor` back as
`cursor` for the next page; it is `null` on the last one.

### Update a product — `PATCH /api/v1/products/{id}`

Every field is optional: `name`, `description`, `is_active`, `require_gpv`,
`key_slug`, `tenant_id`, `packages`. Who may send which field is in the
[API Reference](API-REFERENCE.md#update-product).

---

## Plans

### Create a plan — `POST /api/v1/plans`

```json
{
  "product_id": "uuid",
  "name": "Professional",        // 1–255 characters
  "tier": "tier2",               // 1–50 characters
  "price_monthly": 9900,         // ≥ 0, minor units
  "slug": "professional",        // optional, 1–50 characters, default: the tier
  "price_annual": 99000,         // optional, ≥ 0; omitted, the plan has no annual price
  "max_devices": 5,              // optional, 1–100000
  "max_api_calls": 100000,       // optional, ≥ 0, per month
  "description": "…",            // optional, up to 1000 characters
  "features": ["export", "sso"], // optional
  "lease_ttl_secs": 3600,        // optional, ≥ 1: makes the plan floating
  "device_capped": true,         // optional, default true
  "metadata": {}                 // optional, validated against the product's published plan schema
}
```

### Plan — response of create, get and patch

```json
{
  "id": "uuid",
  "name": "Professional",
  "description": "…",
  "product_id": "uuid",
  "slug": "professional",
  "tier": "tier2",
  "price_monthly": 9900,
  "price_annual": 99000,
  "max_devices": 5,
  "max_api_calls": 100000,
  "is_active": true,
  "metadata": {},
  "features": ["export", "sso"],
  "lease_ttl_secs": null,
  "device_capped": true,
  "created_at": "2026-11-01T10:30:00Z",
  "updated_at": "2026-11-01T10:30:00Z"
}
```

`GET /api/v1/products/{product_id}/plans` answers
`{"items": [Plan], "limit": 50, "next_cursor": …}`, paginated like the product
list.

### Update a plan — `PATCH /api/v1/plans/{id}`

Every field is optional: `name`, `description`, `price_monthly`,
`price_annual`, `max_devices`, `max_api_calls`, `is_active`, `metadata`,
`features`, `lease_ttl_secs`, `device_capped`. For `description`,
`price_annual`, `max_devices`, `max_api_calls` and `lease_ttl_secs`, an
explicit `null` clears the value while an omitted field leaves it unchanged.

### Publish a plan schema — `PUT /api/v1/products/{slug}/plan-schema`

```json
{ "schema_version": 1, "schema_json": { "type": "object" } }
```

`schema_version` is at least 1.

---

## Licences

### Issue a licence — `POST /api/v1/licenses`

```json
{
  "product_id": "uuid",
  "plan_id": "uuid",
  "max_activations": 5,          // 1–10000
  "duration_days": 365,          // 1–36500
  "device_capped": true,         // optional, default true
  "scope": ["healthcare"],       // optional
  "metadata": {"application": "Payroll"}, // optional
  "quantity": 50,                // optional, ≥ 1
  "pending": false,              // optional: true mints it pending_activation
  "product_slug": "myp",         // optional: overrides the key's product segment for this key
  "key_length": 20,              // optional: random hex characters, 16–512
  "import_key": "…"              // migration only: import a key from another system
}
```

### Licence — response of issue, get, rotate, reissue, transfer, activate

```json
{
  "id": "uuid",
  "key": "saw_default-tenant_myp_live_a1b2c3d4e5f6a7b8c9d0_f0e1",
  "key_hash": "sha256-hex",
  "status": "active",
  "is_active": true,
  "current_activations": 0,
  "max_activations": 5,
  "device_capped": true,
  "product_id": "uuid",
  "tenant_id": "default-tenant",
  "require_gpv": false,
  "environment": "live",
  "issued_at": "2026-11-01T10:30:00Z",
  "expires_at": "2027-11-01T10:30:00Z",
  "plan_id": "uuid",
  "plan_slug": "professional",
  "plan_name": "Professional"
}
```

- `plan_slug` and `plan_name` are filled by the list routes and are `null` on
  the routes that return a single licence.
- `key` (the plaintext) is present **only** on the answer that created it:
  issue, rotate, reissue and transfer. Everywhere else only `key_hash` is
  returned.
- `status` is one of `active`, `suspended`, `revoked`, `expired`,
  `pending_activation`.
- `scope`, `metadata` and `quantity` are absent when the licence has none.
- `product_slug` and `product_active` are present only on the routes that load
  the product (key lookup, the issuer's reads).

`GET /api/v1/licenses` and `GET /api/v1/issuer/licenses` answer
`{"items": [Licence], "total": 12, "limit": 50, "next_cursor": …}`.

### Validate — `POST /api/v1/licenses/validate`

Request:

```json
{
  "license_key": "saw_…",
  "proof": { "challenge_id": "chal_…", "proof": "base64", "gpv_proof": "base64-or-omitted" },
  "device_fingerprint": "…",     // optional, and the device_* fields below
  "device_name": "…",
  "device_type": "desktop",
  "device_os": "linux",
  "device_os_version": "6.8"
}
```

Response: `token`, `features`, `expires_at`, `permit`, `quota`,
`device_count`, `device_limit`, `plan`, `tier`, `plan_name`, `environment`,
`entitlements` (`{"features": [...], "limits": {"devices": n|null,
"api_calls_month": n|null}}`) and `signed_entitlement` (absent when the engine
has no signing key). See [Validate License](API-REFERENCE.md#2-validate-license).

### Heartbeat — `POST /api/v1/licenses/heartbeat`

Request `{"license_key": "…", "device_fingerprint": "…"}`. Response:
`{"active": bool, "reason"?, "expires_at"?, "lease_ttl_secs"?, "seats_used"?,
"seats_max"?}`; the optional fields are absent when they do not apply.

### Track usage — `POST /api/v1/licenses/usage`

Authenticated by the licence token (`Authorization: Bearer`). Request:

```json
{ "units": 1, "event_type": "api_calls", "idempotency_key": "optional-stable-key" }
```

`units` defaults to 1. Response:
`{"status": "ok", "message": "…", "current_usage": 1234, "usage_limit": 10000}`.

---

## Devices

`GET /api/v1/licenses/{license_id}/devices` (the holder's view):

```json
[{
  "id": "uuid", "license_id": "uuid", "name": "build-01",
  "fingerprint": "…", "device_type": "desktop",
  "os": "linux", "os_version": "6.8", "is_active": true,
  "last_seen_at": "2026-11-01T10:30:00+00:00",
  "created_at": "2026-10-01T09:00:00+00:00"
}]
```

`GET /api/v1/issuer/licenses/{id}/devices` (the vendor's view) replaces `name`,
`fingerprint` and `os_version` with a per-vendor `device_ref`, and gives the
dates as days. See [the API Reference](API-REFERENCE.md#list-devices-for-a-licence-you-sold).

---

## Geometric proof

### Challenge — `POST /api/v1/geometric-proof/challenge`

Request (all three required):

```json
{ "license_key": "saw_…", "product_slug": "my-product", "device_hash": "sha256-hex" }
```

Response:

```json
{
  "challenge_id": "chal_b4d6232342754d0d",
  "seed": 5678901,
  "ops": [ { "op_type": "mirror_h", "params": {} }, { "op_type": "rotate", "params": { "angle": 90 } } ],
  "expires_at": "2026-11-01T10:35:00+00:00",
  "require_gpv": false,
  "proof_version": 1
}
```

### Prove — `POST /api/v1/geometric-proof/prove`

Request `{"challenge_id": "…", "proof_data": "base64", "gpv_proof": "base64-or-omitted",
"proof_version": 1}`; response `{"valid": true, "message": "…"}`.

The SDKs build these requests for you; see
[Geometric Proof](../security/GEOMETRIC-PROOF.md).

---

## Errors

Every error the engine answers has the same envelope:

```json
{
  "error": "bad_request",
  "message": "This licence expired on 3 March 2027. Renew it to continue.",
  "status": 400,
  "reason": "license_expired"
}
```

`reason` is present only on a coded refusal ([Refusal codes](REFUSAL-CODES.md)),
and `resets_at` (RFC 3339) only on `quota_exhausted`. See
[Error Handling](API-REFERENCE.md#error-handling).

---

## See also

- [API Reference](API-REFERENCE.md)
- [Refusal codes](REFUSAL-CODES.md)
- [Geometric Proof](../security/GEOMETRIC-PROOF.md)
