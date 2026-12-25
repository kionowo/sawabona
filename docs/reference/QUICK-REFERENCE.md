# Sawabona API - Quick Reference Guide

A request with no `X-Tenant-Id` acts for the default tenant, `default-tenant`.

## Quick Commands

```bash
cargo build --release                     # Build release
cargo run -p sawabona-api                 # Run the API server
cargo run -p sawabona-cli -- db migrate   # Apply the schema (the CLI binary is `sawabona`)
cargo test --workspace --lib              # Unit tests (integration tests need PostgreSQL)
cargo clippy --workspace                  # Lint
cargo fmt --all                           # Format
./sawabona-cli/tests/cli_e2e_test.sh      # CLI end-to-end tests (needs a database)
```

Client SDKs: see [SDKS.md](../SDKS.md). Python (`pip install sawabona-sdk`)
and Rust (`sawabona-sdk` on crates.io) install from a registry; the other seven
build from a checkout beside `sawabona`.

## Most-used endpoints

[API Reference](API-REFERENCE.md) lists every route the engine serves, with its
auth; a test fails the build when that table and the router disagree.

```
GET    /health                                 # Health (checks the database)
POST   /api/v1/products                        # Create product
POST   /api/v1/plans                           # Create plan
POST   /api/v1/licenses                        # Issue a licence (key shown once)
GET    /api/v1/licenses/{id}                   # Get by id
POST   /api/v1/licenses/key/lookup             # Get by key: {"license_key": "..."}
POST   /api/v1/licenses/{id}/revoke            # Revoke
POST   /api/v1/geometric-proof/challenge       # Step 1 of a validation
POST   /api/v1/licenses/validate               # Step 2: submit the proof
POST   /api/v1/licenses/heartbeat              # Keep a floating lease alive
POST   /api/v1/licenses/usage                  # Track usage (licence token)
GET    /api/v1/licenses/{license_id}/devices   # Devices of a licence
POST   /api/v1/devices/{id}/deactivate         # Free an activation
POST   /api/v1/webhooks/{provider}             # Payment provider webhook
POST   /api/v1/admin/payments/providers/{provider}/test  # Test a provider's credentials
```

## Authentication

Management routes need an API key; admin routes need an **admin** key:

```bash
curl -H "Authorization: ApiKey <key>" http://localhost:8000/api/v1/licenses
```

The licence token `/validate` returns is for two things only: tracking usage
(`POST /api/v1/licenses/usage`) and reading the licence's own devices.

Open without a key, because the licence key or a provider signature is the
credential: `/health`, the geometric-proof
challenge and prove, `/api/v1/licenses/validate`, `/heartbeat`,
`/package-entitlement`, `/self/devices/release`, `/self/offline-token`,
`/api/v1/webhooks/*`, `/api/v1/store-notifications/*`, `/api/v1/catalogue`,
`/api/v1/catalogue/markets`, the catalogue public key and the signed catalogue
snapshot (`/api/v1/products/{slug}/catalog-snapshot`).

## Rate Limiting

- **100 req/s per IP** with burst of 50
- Health endpoint exempt
- Returns HTTP 429 when exceeded
- `X-Forwarded-For` is read only from a peer in `SAWABONA_SECURITY__TRUSTED_PROXIES`

## Error Format

Every route answers errors with one envelope:

```json
{
  "error": "error_type",
  "message": "Detailed message",
  "status": 400,
  "reason": "machine_code"
}
```

Types: `bad_request` / `validation_error` (400), `unauthorized` (401), `payment_required` (402), `forbidden` (403), `not_found` (404), `conflict` (409), `unprocessable_entity` (422), `rate_limited` (429), `internal_error` / `internal_server_error` (500), `not_implemented` (501), `bad_gateway` (502), `service_unavailable` (503). `reason` (and `resets_at` on a quota) is present only when the refusal has a code.

**Branch on `reason` (or `status`), never on the text of `error` or
`message`.** `message` is for a person and may be reworded; `reason` is the
published contract ([Refusal codes](REFUSAL-CODES.md)).

## Configuration

Variables use the `SAWABONA_` prefix and `__` between section and field. Every
one, with its default, is in [Environment Variables](ENV-VARS-REFERENCE.md).

```bash
SAWABONA_SERVER__ENVIRONMENT=development
SAWABONA_SERVER__HOST=127.0.0.1   # development: this machine only
SAWABONA_SERVER__PORT=8000
SAWABONA_DATABASE__URL=postgres://user:pass@localhost:5432/sawabona
SAWABONA_JWT__SECRET=your-secret-here
SAWABONA_LOGGING__LEVEL=info
```

## Middleware Stack

In the order a request meets them:

1. Edge check (`X-Edge-Auth`, when `SAWABONA_SECURITY__EDGE_SECRET` is set)
2. Path normalization (a trailing slash is trimmed)
3. Rate limiting (per client IP)
4. Authentication (API key or licence token)
5. Tenant context extraction
6. Security headers (HSTS, X-Frame-Options, etc.)
7. Request logging with timing
8. CORS (config-driven origin validation)
9. Compression

## Documentation

- **OpenAPI Spec**: http://localhost:8000/api-docs/openapi.json — engine-operator
  key only, unless `SAWABONA_SERVER__PUBLIC_API_DOCS=true` (which also mounts
  Swagger UI at http://localhost:8000/swagger-ui/index.html)
- **[API Reference](API-REFERENCE.md)** - Detailed endpoint docs
- **[CLI Reference](CLI-REFERENCE.md)** - CLI commands

## Troubleshooting

| Issue | Solution |
|-------|----------|
| Port in use | Change `SAWABONA_SERVER__PORT` |
| DB connection error | Check `SAWABONA_DATABASE__URL` |
| 401 Unauthorized | Send `Authorization: ApiKey <key>`; `X-API-Key` is not read |
| 429 Too Many Requests | Rate limit exceeded, wait or increase limit |
