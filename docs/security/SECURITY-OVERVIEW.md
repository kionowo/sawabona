# Sawabona Security Overview

**Architecture:** Multi-Tenant Rust with Plugin-Based Payment Providers

This document describes the current security posture of the **Sawabona License Server** as implemented in Rust.

## Stack and Dependencies

- **Framework:** Actix-web (async Rust web framework)
- **Database:** SQLx with PostgreSQL (parameterised queries)
- **Authentication:** API keys, and licence JWTs via `jsonwebtoken`
- **Rate Limiting:** Built-in middleware
- **Crypto & Geometry:** `nalgebra`, `aes-gcm`, `sha2`, `hmac`, `hkdf`, `ed25519-dalek`
- **Async Runtime:** Tokio

All dependencies are declared in the workspace `Cargo.toml` and locked in `Cargo.lock`.

## Application Hardening

### HTTP Security

- **Security headers:** Applied by Actix-web middleware (HSTS, X-Content-Type-Options, X-Frame-Options, etc.).
- **CORS:** Configurable via environment variables and applied by Actix-web middleware.
- **Body size limits:** Enforced by Actix-web request size limits.
- **HTTPS:** The engine speaks HTTP; terminate TLS at a reverse proxy or load balancer in front of it.

### Rate Limiting

- One global token-bucket limiter (`RateLimitMiddleware::from_config`, `sawabona-api/src/middleware/rate_limit.rs`), wrapped around the whole app and keyed by client IP (IPv6 normalised to a prefix; `X-Forwarded-For` honoured only from `security.trusted_proxies`).
- Defaults: 100 requests/second per IP with a burst of 50 (`rate_limit.requests_per_second`, `rate_limit.burst_size`); the number of tracked IP buckets is hard-capped (`rate_limit.max_tracked_keys`).
- **Not implemented:** per-endpoint limits, per-API-key limits and per-licence limits. Every route shares the same per-IP quota.

### Authentication & Authorization

- **Management APIs** take an API key as `Authorization: ApiKey <key>`, matched against the keys configured in `SAWABONA_API_KEYS__*` (an Argon2id hash is verified, a plaintext entry is compared in constant time); a key is read-only, write or admin, and may be bound to a tenant or to products.
- **License validation** returns a short-lived JWT (`Authorization: Bearer`) for the licence's own usage and device calls.
- JWT secrets are loaded from environment/config, not hard-coded.
- Optional TOTP second factor and IP allowlist (`security` configuration section).

### Data Protection

- API keys are configuration, not database rows: the engine compares a presented key with the configured list and stores none. Licence keys are stored as SHA-256 hashes. Provider secrets are encrypted with AES-256-GCM (below).
- Database access uses SQLx with parameterized queries.
- Environmental configuration (DB URLs, API keys, JWT secrets) is read from environment variables, `.env` files, or files named by `SAWABONA_<NAME>_FILE`.
- **Encryption at Rest:** Stored secrets (payment-provider credentials, signing seeds, webhook secrets, pending licence keys, undeliverable payment webhooks) are encrypted using AES-256-GCM; other rows are stored in clear.
- **Disk-Level Encryption:** Not provided by Sawabona. Encrypt the database volume at the storage or platform level (see [`ENCRYPTION-AT-REST.md`](./ENCRYPTION-AT-REST.md)).
- **Client-verifiable entitlements:** see [`ENTITLEMENT-SIGNING-ED25519.md`](./ENTITLEMENT-SIGNING-ED25519.md). The engine signs the `/api/v1/licenses/validate` entitlement with Ed25519 (the engine's catalogue key, or a key the vendor registered in `tenant_signing_keys`), and the SDKs verify it against a build-pinned public key; `SAWABONA_CATALOG__REQUIRE_SIGNING` enforces signing. The short-lived usage-tracking JWT remains HS256.

### Payment Provider Security

- **API Key Encryption:** Payment provider API keys are encrypted at rest using AES-256-GCM before storage in database.
- **Webhook Verification:** Every incoming payment webhook is verified before processing: with the provider's own signature scheme, or, for Mollie, which signs nothing, by reading the payment back from Mollie's API.
- **Provider Isolation:** Each payment provider is its own crate, compiled in only when its feature is enabled.
- **Secrets Rotation:** A provider's stored credentials are replaced through the Admin API without a restart.

## License Revocation Pipeline

Revoking a licence sets its `status` to `revoked`, and validation refuses it from that status, read from the database on every call; the engine keeps no separate revocation cache. Revoking or rotating a key also records the old key's SHA-256 hash in the `revoked_keys` tombstone table (append-only), so that key can never be issued again, for example through an import. A rotated-away key matches no licence at all. Devices bound to the revoked license remain in the DB for audit purposes but cannot validate.

A licence token or signed entitlement issued before the revocation stays valid until it expires (at most 24 hours for a licence token) — see [`ENTITLEMENT-SIGNING-ED25519.md`](./ENTITLEMENT-SIGNING-ED25519.md) §7.

## Device Binding & Fingerprinting

License validation binds device-capped licenses to physical devices:

- **Fingerprint**: computed by the SDK on the client (a SHA-256 hash of the machine's identity) and sent with the proof
- **Activation limits**: Configurable per-license `max_activations` (enforced via `SELECT ... FOR UPDATE` to prevent race conditions)
- **Re-validation**: Existing devices are recognized and don't consume additional activation slots
- **License portability**: A device with a revoked license can activate on a new license (binding is per-license, not global)

## Telemetry & Attack Detection

Sawabona includes security monitoring capabilities:

- **Licence audit:** Validations, refusals, unknown-key attempts and administrative changes are recorded in `license_audit_log`.
- **Security events:** A request refused by the IP allowlist or the TOTP check is logged as a security event. Failed API-key attempts are not counted per source, and nothing locks a source out.
- **Webhook Verification:** All payment webhooks are verified before processing.
- **Rate Limiting:** Protects against brute force and DoS attacks.
- **Structured Logging:** Security events are logged with timestamps and context.

**Important:**

- Treat security monitoring as a **defence-in-depth** feature, not a replacement for standard security controls.
- Deploy behind a WAF/DDoS protection layer in production.

## Areas That Are Out of Scope in This Repo

The following security-sensitive capabilities are **not implemented** in this repository and must be provided by your own infrastructure:

- WAF / DDoS protection in front of the API.
- Centralized log aggregation and SIEM rules.
- Secret management (Vault, AWS Secrets Manager, Azure Key Vault, etc.).
- Certificate management and HTTPS termination (reverse proxy / ingress controller).

## Multi-Tenant Architecture

Sawabona is a **multi-tenant** server: one deployment can serve several tenants (ISVs), each with several products.

- Tenant-owned rows carry a `tenant_id`; the `tenancy` config section sets the default and owner tenants (`SAWABONA_TENANCY__DEFAULT_TENANT`, `SAWABONA_TENANCY__OWNER_TENANT`).
- A tenant-bound API key cannot claim another tenant via `X-Tenant-Id`, and handlers reject access to another tenant's resources with 403 (`sawabona-api/src/middleware/tenant.rs`).
- Product keys are confined to their product (`sawabona-api/src/middleware/product_scope.rs`); API keys also carry a `live`/`test` environment checked against the licence (`sawabona-api/src/middleware/auth.rs`).
- A tenant may register its own Ed25519 entitlement-signing key (`tenant_signing_keys`); without one, the engine's catalogue key signs.

See the cross-tenant isolation section of [`THREAT-MODEL.md`](./THREAT-MODEL.md) and [`ENCRYPTION-AT-REST.md`](./ENCRYPTION-AT-REST.md).

## Recommended Operational Practices

- Run the Sawabona server behind a reverse proxy with HTTPS enforced.
- Store secrets (DB passwords, JWT keys, admin API keys) in a secret manager, not in source control.
- Enable database backups and test restores regularly.
- Monitor authentication failures and rate-limit refusals in the engine's logs, and unknown-key attempts in `license_audit_log`.
- Keep dependencies up to date pinned by `Cargo.lock`, and run `cargo audit` against it.
