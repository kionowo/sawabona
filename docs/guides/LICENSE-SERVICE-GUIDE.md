# License Validation Service Guide

> Four providers are offered for new integrations: Stripe, Paddle, Mollie and pawaPay. PayPal and Flutterwave are being withdrawn from the offer; their existing adapters are still present in this engine version. Technical references below describe that code, not a recommendation to start a new integration.

## Overview

What a licence is to the engine: its key format, how it binds devices, how a
validation is decided, what happens when the engine is unreachable, and the
audit trail every change leaves.

## License Key Format

Keys follow the format (always 6 segments):

```
{prefix}_{tenant}_{product}_{env}_{random_hex}_{checksum}
```

A prefix leads every key, a recognisable marker (similar to Stripe's
`sk_live_`): `saw` by default (`SAWABONA_LICENSE__PREFIX`), or the one a
tenant's branding sets (`PUT /api/v1/admin/branding/tenants/{tenant}`).

### Components

| Segment | Description | Example |
|---------|-------------|---------|
| `prefix` | Key prefix: the engine's, or the tenant's own | `saw` |
| `tenant` | Organisation/customer slug, `[a-z0-9-]` — no `_` | `default-tenant` |
| `product` | The product's `key_slug`: 1-8 characters, `[a-z0-9-]` — no `_` | `myapp`, `acme-pro` |
| `env` | Environment tag | `live` or `test` |
| `random_hex` | Cryptographically-random hex (length set by `SAWABONA_LICENSE__KEY_LENGTH`, default 20) | `a1b2c3d4e5f6a7b8c9d0` |
| `checksum` | First 4 hex chars of CRC-32 over preceding parts | `f0e1` |

### Examples

```
saw_default-tenant_myapp_live_a1b2c3d4e5f6a7b8c9d0_f0e1      # product myapp (live)
saw_default-tenant_acme-pro_test_9c8d7e6f5a4b3c2d1e0f_ab12   # product acme-pro (test)
saw_acme_myapp_live_a1b2c3d4e5f6a7b8c9d0_5678                # custom tenant "acme"
```

### Configuration

Environment variables (via `SAWABONA_` prefix + `__` nesting):

| Variable | Default | Description |
|----------|---------|-------------|
| `SAWABONA_LICENSE__PREFIX` | `saw` | Product-family prefix |
| `SAWABONA_LICENSE__KEY_LENGTH` | `20` | Random hex chars (even, 16..=512) |
| `SAWABONA_TENANCY__DEFAULT_TENANT` | `default-tenant` (from `DEFAULT_TENANT_ID`) | Default tenant slug (lives under the `tenancy` config table, not `license`) |

### Checksum Validation

Keys include a CRC-32 checksum (IEEE / ISO 3309) for typo detection:

```rust
use sawabona_core::key_generation::validate_checksum;

let is_valid = validate_checksum("saw_default-tenant_myapp_live_a1b2c3d4e5f6a7b8c9d0_f0e1");
// true if checksum matches, false if corrupted/typo
```

## Device Binding

Device binding ties a license to specific hardware/installations. It is wired into the `/api/v1/licenses/validate` endpoint.

### How It Works

1. **Client sends fingerprint**: The `device_fingerprint` field in the validation request identifies the device.
2. **Auto-registration**: If the fingerprint is new, the server registers the device (checking activation limits).
3. **Activation limits**: If `current_activations >= max_activations`, validation returns HTTP 403.
4. **Last-seen tracking**: Existing devices get their `last_seen_at` updated on every validation.
5. **JWT includes fingerprint**: The issued JWT contains `device_fingerprint` in its claims.

### Device Management Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/v1/licenses/{license_id}/devices` | List devices for a license |
| `POST` | `/api/v1/devices/{id}/deactivate` | Deactivate a device (frees an activation slot) |
| `POST` | `/api/v1/licenses/self/devices/release` | The holder frees their own device, with the licence key alone |
| `DELETE` | `/api/v1/devices/{id}` | Delete a device permanently |

### Device Fields

| Field | Type | Description |
|-------|------|-------------|
| `fingerprint` | String | Unique hardware identifier (required) |
| `name` | String | Human-readable device name (optional, auto-generated) |
| `device_type` | String | `desktop`, `mobile`, `server`, etc. (optional) |
| `os` | String | Operating system (optional) |
| `os_version` | String | OS version (optional) |
| `is_active` | Boolean | Whether the device counts toward activation limit |

## How the server decides

Validation is two requests, and an SDK makes both:

1. `POST /api/v1/geometric-proof/challenge` resolves the key. An unknown key is
   refused with 404 `license_not_found`; a licence that is expired, revoked,
   suspended or waiting for its replacement key is refused with 400 and its
   [refusal code](../reference/REFUSAL-CODES.md). Otherwise the engine returns a
   challenge.
2. `POST /api/v1/licenses/validate` carries the proof. The engine checks the
   proof, the licence's status and expiry again, the product's own status, and
   the device. It answers with a licence token (a JWT, valid 24 hours and never
   past the licence's `expires_at`) and, when a signing key is configured, a
   signed entitlement envelope.

**Revocation** sets the licence's status to `revoked`, which both steps refuse
from then on. It also records the key's hash in `revoked_keys`, a tombstone that
stops the same key from ever being imported again. Revoking deletes nothing:
the licence and its devices stay, for the audit trail.

**Tokens** name the key they were minted for. After a key rotation, a token
minted before it is refused with 401 `license_token_stale` on the routes a
token may call.

`sawabona-core` also contains a `LicenseService` with a Redis revocation cache,
a Bloom filter over `revoked_keys` and a multi-version key validator. The
server does not use them: its decision is the one above, read from the
database on every request.

## License Portability

A device whose license was revoked can activate on a **new license** without issue. The device-to-license binding is per-license, not global:

- Device records on the revoked license remain in the DB (audit trail)
- The same `device_fingerprint` can register under a different license
- Each license tracks its own `current_activations` / `max_activations` independently

This supports real-world scenarios like license upgrades, policy changes, or customer re-purchases.

## Automatic License Creation from Payments

A verified payment webhook issues the licence: the engine maps the provider's
price or plan to a Sawabona plan and mints the key. Which event, which field
and which mapping table, for each provider, is in [Payments](../payments.md).

## Offline Mode (Client-Side)

Every client SDK except `sawabona-sdk-rust` keeps a local cache of its last successful validation and can fall back to it while the server is unreachable. The Rust SDK is a stateless HTTP client: no cache, no offline usage buffer. The details below are given for `sawabona-sdk-py` and `sawabona-sdk-ts`; the other SDKs describe theirs in their own README. It works as follows:

### Grace Period

When the license server is unreachable, SDK clients fall back to a locally cached validation token for a configurable grace period (default: 72 hours in the Python and TypeScript SDKs). After the grace period expires, validation fails until connectivity is restored.

### Cache Location

- **sawabona-sdk-py**: `~/.sawabona_license_cache/` (configurable via `cache_dir`)
- **sawabona-sdk-ts**: OS-specific app data directory (configurable via `cacheDir`)

### HMAC Integrity Protection

Cached tokens are sealed with an HMAC derived from the license key. On load, the HMAC is verified before the cached data is trusted. If integrity verification fails, the corrupted cache is automatically cleared and a fresh online validation is required. The seal only detects corruption: anyone holding the key can recompute it. What refuses a forged cache is the signed entitlement inside it, re-verified against the pinned public key on load (see [Client SDKs](../SDKS.md#trust-and-production)).

### Delta Usage Tracking

While offline, usage events are tracked locally. When connectivity is restored, accumulated deltas are synced to the server on the next successful validation.

### After a Refusal

When the server refuses a licence (revoked, expired, suspended), or a cached entitlement is rejected, the SDK drops the licence's features and token at once, before it touches the disk. The cache then stays refused: a later outage cannot bring the old token back. Only a successful online validation lifts it.

If removing the cached files fails, the SDK still returns the refusal, not the file error. The file error is attached to the refusal as an extra field (for example `cacheCleanupError` in TypeScript, `cache_cleanup_error` in Python). Every SDK with a cache behaves this way.

In the same SDKs, clearing the cache by hand (`invalidateCache()` and its equivalents) reports a file it could not remove, as an error or exception. The licence is dropped from memory either way.

For SDK-specific configuration, see each SDK's README, listed in [Client SDKs](../SDKS.md).

## Metrics

The engine exposes no metrics endpoint (Prometheus or otherwise); it logs
structured events to standard output.

---

## Licence audit trail

`license_audit_log` records what happened to a licence: `validate`, `activate`,
`revoke`, `rotate`, `transfer`, `plan_change`, `release` (the holder freed one
of their own seats), `offline_token`, and `unknown_key`. Mutating
acts are recorded where they all converge, before the outgoing webhook is
enqueued and independently of it — an unreachable subscriber must not cost the
record that the act happened.

`offline_token` is written once the token is signed. A refused request (a
licence that is not active) issues nothing and leaves no row.

Reads are scoped by product: several vendors share this engine, and which
licences validate, from where and how often is competitive information.

Two things to know before reading counts:

- **A validation is not a login.** Consumers cache a validation result (a
  gateway that caches for 300 s turns six sign-ins in five minutes into one
  validation).
- **Retries inflate rows.** A client SDK retries a failed validation, so a few
  human attempts can write dozens of rows. Judge a sweep on
  `/api/v1/audit/unresolved/summary`, which groups by key and reports
  `distinct_minutes` and `distinct_ips` — retries collapse into one minute, and
  one key tried from many addresses is the loudest row rather than the quietest.

Attempts that matched no licence are **not** attributed to a product. The only
thing naming a product on an invented key is the segment the caller typed, and
the caller is the party under suspicion; attributing on it would let anyone
write rows into anyone's trail. They surface at operator scope instead.

Revocation invalidates consumer caches: the outgoing `license.revoked` event
carries `key_hash`, the SHA-256 digest a gateway can use as its cache key, so it
drops exactly that licence without the plaintext ever crossing
the wire.

### Read Tokens & Webhook Endpoints (admin)

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| POST | `/api/v1/admin/read-tokens` | Admin | Create a scoped read token |
| GET | `/api/v1/admin/read-tokens` | Admin | List read tokens |
| DELETE | `/api/v1/admin/read-tokens/{id}` | Admin | Revoke a read token |
| POST | `/api/v1/webhook-endpoints` | Admin | Register an outgoing webhook endpoint |
| GET | `/api/v1/webhook-endpoints` | Admin | List webhook endpoints |
| PATCH | `/api/v1/webhook-endpoints/{id}` | Admin | Change the subscribed events, keeping the signing secret |
| DELETE | `/api/v1/webhook-endpoints/{id}` | Admin | Delete a webhook endpoint |
| DELETE | `/api/v1/webhook-endpoints?product_id=…&url=…` | Admin | Delete a webhook endpoint by its destination |

### Payment Webhooks (inbound)

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| POST | `/api/v1/webhooks/{provider}` | Signature-verified / public | Handle inbound provider webhook |
| POST | `/api/v1/webhooks/{provider}/t/{tenant}` | Signature-verified / public | The same, for a vendor collecting on their own account |

Supported providers: `stripe`, `flutterwave`, `paypal`, `paddle`, `mollie`,
`pawapay` — each compiled in and listed in `SAWABONA_PAYMENT_PROVIDERS`

### Payment Administration

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/api/v1/admin/payments/providers` | Admin | List providers + status |
| GET | `/api/v1/admin/payments/providers/{provider}` | Admin | Get provider config |
| PUT | `/api/v1/admin/payments/providers/{provider}` | Admin | Update provider config |
| POST | `/api/v1/admin/payments/providers/{provider}/test` | Admin | Test provider health |
| GET | `/api/v1/admin/payments/tenants/{tenant}` | Admin | The providers a vendor has configured for their own account |
| GET, PUT, DELETE | `/api/v1/admin/payments/tenants/{tenant}/{provider}` | Admin | Read, store or forget a vendor's own credentials for one provider |

> **Note:** Public/Proof/Signature routes are the bootstrap + machine-to-machine
> paths a client uses before (or without) a token. Admin routes require the
> `Authorization: ApiKey` admin credential.

### License Validation Flow

Clients obtain a JWT through a two-step challenge-response protocol:

**Step 1 — Request a challenge**

```
POST /api/v1/geometric-proof/challenge
Body:     { "license_key", "product_slug", "device_hash" }
Response: { "challenge_id", "seed", "ops", "proof_version", "require_gpv", "expires_at" }
```

`ops` is an array of `{ "op_type", "params" }` objects. Each op's JSON
serialization is canonical (sorted keys, compact separators) and must be hashed
**verbatim** by the client when computing the proof.

**Step 2 — Submit proof and receive token**

```
POST /api/v1/licenses/validate
Body:     { "license_key", "device_fingerprint", "proof": { "challenge_id", "proof", "gpv_proof" } }
Response: { "token", "features", "expires_at", "permit", "quota", "device_count", "device_limit", "plan", "tier", … }
```

`device_fingerprint` is optional (as are `device_name`, `device_type`,
`device_os`, `device_os_version`); `gpv_proof` is required only when the
challenge said `require_gpv: true`.

```mermaid
sequenceDiagram
    participant C as Client
    participant A as sawabona-api

    C->>A: POST /api/v1/geometric-proof/challenge<br/>{license_key, product_slug, device_hash}
    A-->>C: {challenge_id, seed, ops, proof_version, require_gpv, expires_at}
    Note over C: Compute proof from seed + ops
    C->>A: POST /api/v1/licenses/validate<br/>{license_key, device_fingerprint, proof:{challenge_id, proof}}
    A-->>C: {token, features, expires_at, permit, quota, device_count, device_limit}
```
