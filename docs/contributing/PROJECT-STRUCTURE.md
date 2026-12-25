# Sawabona Rust Project Structure

## Repository Layout

Directories and their main files. For a single file's contents, read it: a
file-by-file list here went stale within weeks the last time, and
`ls`/`cargo doc` are always current.

```
sawabona/
├── Cargo.toml                 # Workspace root
├── LICENSE, LICENSE-APACHE    # BUSL-1.1 for the engine; Apache-2.0 after the Change Date
├── Dockerfile                 # Production image (no config/ inside; see ENV-VARS-REFERENCE)
├── docker-compose.yml         # Local engine + PostgreSQL
├── .env.example               # Variable template; a test checks that it loads
├── config/development.toml    # Development defaults, read when ENVIRONMENT is unset
├── mkdocs.yml, mkdocs_hooks.py # The docs.sawabona.dev site (docs/ only)
│
├── sawabona-core/             # Domain, database and services (no HTTP)
│   ├── config/challenges/     # Bundled challenge YAML
│   └── src/
│       ├── config.rs          # The configuration and its start-up guards
│       ├── key_generation.rs  # Licence key format, checksum, environments
│       ├── catalog/           # Signed entitlements and catalogue snapshots
│       ├── challenge/         # Challenge engine and its storage (memory / Redis)
│       ├── crypto/            # AES-256-GCM encryption at rest, the keyring
│       ├── db/                # Pool, migrations.rs, schema contract, repositories/
│       ├── models/            # Licence, product, plan, device, tenant, …
│       ├── security/          # API keys, TOTP, IP allowlist, fingerprint, monitoring
│       ├── services/          # catalog.rs (the rules every write path shares), payments/, stores/
│       └── webhooks/          # Outgoing webhooks: dispatcher, SSRF guard
│
├── sawabona-proof/            # Geometric-proof kernel, Apache-2.0 (no DB, no server)
│   └── src/                   # crypto/, geometry/, targets/ (figure families), proof/
├── sawabona-proof-ffi/        # Stable C ABI over the kernel (include/sawabona_proof.h)
│
├── sawabona-api/              # The REST API server
│   └── src/
│       ├── main.rs, lib.rs    # Start-up: init() and the background tasks
│       ├── routes.rs          # Every route
│       ├── handlers/          # One file per area: licenses, products, payments, webhooks, …
│       ├── services/          # Payment-provider bootstrap, metered usage, tenants
│       └── middleware/        # auth, edge, tenant, product_scope, client_ip, rate_limit, security, …
│
├── sawabona-cli/              # The `sawabona` command
│   └── src/commands/          # db, license, product, plan, key, server, config, health, init, interactive
│
├── sawabona-payments/         # One crate per provider: stripe, paddle, paypal,
│                              #   flutterwave, mollie, pawapay (cargo features)
├── templates/                 # Starter projects per provider (`sawabona init provider`)
├── examples/                  # catalog.example.toml, self-hosted deployment, CLI, webhooks
├── deploy/kubernetes/         # Kubernetes manifests for a self-hosted engine
├── scripts/                   # e2e-engine.sh, sql/ (restricted role), test helpers
├── tests/conformance/         # The vectors every client SDK's conformance suite runs
│
└── docs/                      # Published at docs.sawabona.dev
    ├── GETTING-STARTED.md, REFERENCE.md, SDKS.md, payments.md, …
    ├── guides/                # Deployment, ISV onboarding, licence service, providers
    ├── reference/             # API, CLI, environment variables, refusal codes
    ├── security/              # Threat model, hardening, encryption, secrets, proof
    ├── targets/               # The figure families
    └── contributing/          # Developer, testing, this page
```

> Integration tests live in each crate's own `tests/` directory (e.g.
> `sawabona-api/tests/`, `sawabona-proof-ffi/tests/`). The top-level `tests/`
> holds only the SDK conformance vectors. See the Testing section below.

## Module Hierarchy

### sawabona-core

```
sawabona_core
├── config            # Config, ServerConfig, DatabaseConfig, LoggingConfig, RateLimitConfig
├── error             # Error (enum), Result<T>
├── logging           # init_logging()
├── crypto            # encryption: AES-256-GCM Keyring, encode/decode_encrypted_secret
├── challenge         # ChallengeConfig/Parameters, challenge engine (proof protocol v1)
├── key_generation    # license-key generation + KeyEnvironment
├── models
│   ├── License
│   ├── Product
│   ├── Plan
│   ├── PlanRevision
│   ├── ProductPlanSchema
│   ├── Device
│   ├── Quota
│   ├── Tenant
│   ├── UsageRight
│   ├── ValidationLog
│   ├── Webhook (event log + endpoints)
│   └── payment_integration (Stripe/Paddle/PayPal/Flutterwave/Mollie/pawaPay configs; secrets encrypted at rest)
├── catalog           # signed entitlements, catalogue snapshots, refusal codes
├── security          # API keys, TOTP, IP allowlist, fingerprint, monitoring
├── webhooks          # outgoing webhooks: dispatcher, licence-expiry sweep, SSRF guard
├── services
│   ├── catalog       # the rules every write path shares
│   ├── license
│   ├── stores        # App Store, Google Play, AppGallery
│   └── payments      # PaymentProviderTrait, ProviderConfig, factory, registry, resolver
└── db
    ├── connection    # Database (type alias), create_pool()
    ├── migrations    # run_migrations()
    └── repositories
        ├── ProductRepository
        ├── PlanRepository
        ├── PlanRevisionRepository
        ├── ProductPlanSchemaRepository
        ├── LicenseRepository
        ├── DeviceRepository
        ├── QuotaRepository
        ├── PaymentRepository
        ├── PendingLicenseKeyRepository
        ├── RevokedKeyRepository
        ├── SigningKeyRepository, BrandingRepository, StoreRepository
        ├── UsageRightRepository, RetentionRepository
        └── WebhookRepository
```

### sawabona-proof / sawabona-proof-ffi

```
sawabona_proof                         # the single canonical proof kernel
├── crypto            # derive_key (HKDF), hmac_sha256, sha256_hex
├── geometry          # Point2D/Segment, transforms, figures/
├── targets           # FigureCollection sets, resolve_collection()
└── proof
    ├── selection     # derive_figure_index, figure_descriptor, derive_proof_key, derive_geo_params
    ├── tile          # build_tile
    ├── invariants    # compute_gpv (GeometricProofVector)
    └── compute       # compute_proof / verify_proof

sawabona_proof_ffi                     # C ABI over the kernel (re-binds, never reimplements)
├── sawabona_compute_proof_v2()
├── sawabona_sha256_hex()
├── sawabona_hmac_sha256()
├── sawabona_proof_version()
├── sawabona_abi_version()
└── sawabona_string_free()
```

### sawabona-api

```
sawabona_api                 # main ones; every route is in routes.rs
├── state
│   └── AppState
├── handlers
│   ├── health_check()
│   ├── get_tenant_info()
│   ├── create_product()
│   ├── get_product()
│   ├── list_products()
│   ├── create_license()
│   ├── get_license()
│   ├── lookup_license_by_key_post()
│   ├── validate_license()
│   ├── revoke_license()
│   ├── track_license_usage_keyless()
│   ├── list_devices()
│   ├── deactivate_device()
│   ├── delete_device()
│   ├── generate_challenge()
│   ├── verify_proof()
│   ├── handle_webhook()
│   ├── list_providers()
│   ├── get_provider()
│   ├── update_provider()
│   └── test_provider_health()
├── middleware
│   ├── auth (JWT + API key)
│   ├── edge, tenant, product_scope, client_ip
│   ├── rate_limit
│   ├── logging
│   └── security (headers)
└── routes
    └── create_router()
```

### sawabona-cli

One module per command group in `sawabona-cli/src/commands/`, dispatched from
`main.rs`. What each command does, with its options, is in the
[CLI Reference](../reference/CLI-REFERENCE.md).

## Key Files by Purpose

### Configuration

- `sawabona-core/src/config.rs` - Environment-based configuration
- `.env.example` - Configuration template

### Error Handling

- `sawabona-core/src/error.rs` - Domain error types

### Logging

- `sawabona-core/src/logging.rs` - Structured logging setup

### Domain Models

- `sawabona-core/src/models/license.rs` - License entity
- `sawabona-core/src/models/product.rs` - Product entity
- `sawabona-core/src/models/plan.rs` - Plan entity
- `sawabona-core/src/models/plan_revision.rs` - Plan revision (audit)
- `sawabona-core/src/models/product_plan_schema.rs` - Per-product plan schema
- `sawabona-core/src/models/tenant.rs` - Tenant entity
- `sawabona-core/src/models/device.rs` - Device entity
- `sawabona-core/src/models/quota.rs` - Usage quota
- `sawabona-core/src/models/usage_right.rs` - Usage right (keyless purchase)
- `sawabona-core/src/models/validation_log.rs` - Validation audit log
- `sawabona-core/src/models/webhook.rs` - Webhook event log + endpoints
- `sawabona-core/src/models/payment_integration.rs` - Provider configs (secrets encrypted at rest)

### Database

- `sawabona-core/src/db/connection.rs` - Connection pool
- `sawabona-core/src/db/migrations.rs` - Schema creation
- `sawabona-core/src/db/repositories/*.rs` - Data access

### API

- `sawabona-api/src/state.rs` - Shared application state
- `sawabona-api/src/handlers/*.rs` - HTTP endpoints
- `sawabona-api/src/routes.rs` - Route definitions

### CLI

- `sawabona-cli/src/main.rs` — entry point; the binary is `sawabona`
- `sawabona-cli/src/commands/` — one file per command group; see the
  [CLI Reference](../reference/CLI-REFERENCE.md)

## Dependency Graph

```
sawabona-cli
├── sawabona-api
│   ├── sawabona-payment-* (by cargo feature)
│   └── sawabona-core
│       ├── sawabona-proof
│       ├── tokio
│       ├── serde
│       ├── sqlx
│       ├── uuid
│       ├── chrono
│       ├── config
│       ├── dotenvy
│       ├── tracing
│       ├── tracing-subscriber
│       ├── thiserror
│       └── anyhow
│
└── sawabona-core (same as above)
```

<!-- Lines of Code section removed — run `tokei` or `cloc` for current counts. -->

## Build Artifacts

After `cargo build`:

```
target/
├── debug/
│   ├── sawabona (CLI binary)
│   ├── sawabona-api (server binary)
│   ├── deps/
│   └── ...
└── release/
    ├── sawabona (optimized CLI binary)
    ├── sawabona-api (optimized server binary)
    ├── deps/
    └── ...
```

## Testing

Unit tests sit beside the code in `#[cfg(test)]` modules; integration tests in
each crate's `tests/` directory; the CLI's end-to-end script is
`sawabona-cli/tests/cli_e2e_test.sh`. How to run them, and what needs a
database, is in the [Testing Guide](TESTING-GUIDE.md).

```bash
cargo test --workspace --lib                    # Unit tests, no database
cargo test --workspace                          # All Rust tests (needs PostgreSQL)
./sawabona-cli/tests/cli_e2e_test.sh           # CLI E2E (needs PostgreSQL)
```
