# Testing Guide

This guide documents the testing infrastructure and best practices for Sawabona.

## Test Overview

Tests live in every crate: `sawabona-core`, `sawabona-api`, `sawabona-cli`,
`sawabona-proof`, `sawabona-proof-ffi` and the payment providers under
`sawabona-payments/`. `cargo test --workspace -- --list` prints them all.

## Test Organization

The testing infrastructure is organized into five main categories:

- **Unit tests**: Embedded in source files using `#[cfg(test)]` modules
- **Integration tests**: Located in each crate's `tests/` directory, with shared utilities in `sawabona-core/tests/common/` and `sawabona-api/tests/common/`
- **E2E tests**: Shell-based tests in `sawabona-cli/tests/`, real-DB lifecycle tests in `sawabona-api/tests/`, full API E2E in `sawabona-core/tests/e2e_device_lifecycle_test.rs`, and Stripe payment E2E in `sawabona-core/tests/e2e_stripe_payment_test.rs`
- **Benchmarks**: Located in `benches/` directories using Criterion
- **Property-based tests**: Using proptest for invariant verification

## Running Tests

### Run all Rust tests

```bash
cargo test --workspace --lib   # unit tests, no database
cargo test --workspace         # everything: needs a migrated PostgreSQL, an encryption key and, for the e2e_* binaries, a running engine
```

The setup for the second is in
[CONTRIBUTING.md](https://github.com/kionowo/sawabona/blob/main/CONTRIBUTING.md#integration-tests-requires-postgresql).

### Run per-crate tests

```bash
cargo test -p sawabona-core
cargo test -p sawabona-api
cargo test -p sawabona-payment-stripe
cargo test -p sawabona-cli
```

Test counts change with every PR, so this guide does not quote them. To count
the tests in a crate without running them:

```bash
cargo test -p sawabona-core -- --list 2>/dev/null | grep -c ': test$'
```

Many `sawabona-api` integration tests need a database and an encryption key in
the environment, and fail rather than skip without them:

```bash
export SAWABONA_DATABASE__URL=postgresql://postgres:postgres@localhost:5432/sawabona_test_mine  # or DATABASE_URL; the name must contain "test"
export SAWABONA_ENCRYPTION_KEY=$(openssl rand -base64 32)   # base64, 32 bytes
export SAWABONA_ADMIN_API_KEY=local-admin-key               # tests that call admin routes; never test-admin-key
```

### Run CLI E2E tests (requires PostgreSQL)

```bash
./sawabona-cli/tests/cli_e2e_test.sh
```

### Run specific test

```bash
cargo test test_name
```

### Run with output

```bash
cargo test -- --nocapture
```

### Coverage (per-crate)

```bash
cargo tarpaulin -p sawabona-core --skip-clean --out Stdout
```

### Run benchmarks

```bash
cargo bench
```

### Run benchmarks for specific package

```bash
cargo bench -p sawabona-core
```

## Test Fixtures

`sawabona-core/tests/common/fixtures.rs` provides factory functions for creating test data:

```rust
use common::fixtures::*;

let product = create_test_product();
let plan = create_test_plan(product.id);
let license = create_test_license_active(product.id, plan.id);   // also _expired, _revoked
let device = create_test_device(license.id);
```

Each has an `insert_test_*` twin that writes the row and returns it
(`insert_test_product(&pool)`, `insert_test_plan(&pool, product_id)`, …).

## Test Helpers

`sawabona-core/tests/common/helpers.rs` provides assertion helpers:

```rust
use common::helpers::*;

// Floating-point comparison with epsilon
assert_approx_eq(1.0, 1.0000001, 1e-5);

// Default epsilon (1e-6)
assert_approx_eq_default(1.0, 1.0000001);

// Range assertions
assert_in_range(value, min, max);
assert_positive(value);
assert_non_negative(value);

// Test logging setup
setup_tracing();
```

## Database Testing

Use `TestDatabase` for isolated database tests:

```rust
use common::db::TestDatabase;

#[tokio::test]
async fn test_with_database() {
    let db = TestDatabase::setup().await;
    let pool = db.pool();

    // ... test code ...

    db.teardown().await;
}
```

## Mock Services

Mock implementations are in `sawabona-core/tests/common/mocks.rs`:

```rust
use common::mocks::*;

// Mock Redis client
let redis = MockRedisClient::new();
redis.set("key", "value", 3600).await.unwrap();

// Mock challenge storage
let storage = MockChallengeStorage::new();
storage.store("id", "challenge").await.unwrap();
```

## Property-Based Testing

Use `proptest` for invariant testing:

```rust
use proptest::prelude::*;

proptest! {
    #[test]
    fn prop_area_positive(side in 0.1f64..100.0) {
        let square = Square::new(Point2D::new(0.0, 0.0), side);
        prop_assert!(square.area() > 0.0);
    }
}
```

## Payment Provider Testing

No test calls a real payment provider. Each adapter crate's unit tests sign
webhook payloads with a test secret and check verification and parsing:

```bash
cargo test -p sawabona-payment-stripe
cargo test -p sawabona-payment-paddle
```

The API's webhook, checkout and refund paths are covered in
`sawabona-api/tests/` with in-process provider doubles and a real PostgreSQL
(for example `webhooks.rs`, `checkout_intent_tests.rs`,
`paypal_refund_reversal_tests.rs` for historical refund compatibility; the direct provider itself is retired).

## GPV (Geometric Proof Vector) Testing

GPV is an optional second proof factor alongside HMAC. When a product has `require_gpv = true` and the global config `gpv.enabled = true`, both proofs must pass during verification.

### GPV test files

| File | Description |
|------|-------------|
| `sawabona-core/tests/gpv_dual_proof_tests.rs` | Self-contained dual-proof logic (no DB) |
| `sawabona-core/tests/gpv_db_integration_tests.rs` | Full flow with real PostgreSQL |

### Running GPV tests

```bash
# Self-contained tests (no DB required)
cargo test --package sawabona-core --test gpv_dual_proof_tests

# Real-DB integration tests: PostgreSQL from SAWABONA_DATABASE__URL, then
# DATABASE_URL (falls back to postgres://postgres:postgres@db:5432/sawabona_test)
cargo test --package sawabona-core --test gpv_db_integration_tests -- --test-threads=1
```

Note: DB integration tests use `#[serial]` and should run with `--test-threads=1` to avoid table truncation conflicts.

### What the DB integration tests cover

1. **`test_gpv_dual_proof_with_real_db`** — Full lifecycle: insert product with `require_gpv=true`, create license, generate challenge, compute both HMAC and GPV proofs, verify both on the server side.
2. **`test_hmac_only_product_in_db`** — Product with `require_gpv=false`: only HMAC proof is needed, GPV is skipped.
3. **`test_gpv_proof_fails_wrong_key_with_db`** — Client computes GPV proof with a wrong license key; server rejects it.
4. **`test_require_gpv_db_roundtrip`** — Verifies the `require_gpv` boolean persists correctly through DB INSERT → SELECT (by ID and by slug).
5. **`test_mixed_gpv_products_in_db`** — Two products (GPV on/off) in the same DB; verifies per-product challenge flags and dual-proof for the GPV-enabled product.

### GPV test procedure (manual)

To manually verify GPV wiring end-to-end:

1. Ensure PostgreSQL is running (`pg_isready -h localhost -p 5432`)
2. Run migrations: `sawabona db migrate`
3. Create a product with GPV enabled via API (admin key from your configuration):
   ```bash
   curl -X POST http://localhost:8000/api/v1/products \
     -H "Authorization: ApiKey $SAWABONA_ADMIN_API_KEY" \
     -H "Content-Type: application/json" \
     -d '{"name":"GPV Product","slug":"gpv-prod","version":"1.0","require_gpv":true}'
   ```
4. Verify the response includes `"require_gpv": true`
5. Generate a challenge for a license bound to this product — response should include `"require_gpv": true`
6. Submit proof without `gpv_proof` field — should return 400 (GPV proof missing)
7. Submit proof with correct `gpv_proof` — should return 200

## Revoked-Key Tombstone Tests

`sawabona-core/tests/revoked_key_tombstone_tests.rs` checks the `revoked_keys`
table against a real PostgreSQL: a tombstone is written once and reads back by
key and by hash. The tombstone is what stops a revoked or rotated key from being
issued again; the guard is on the issuance path (`catalog::create_license`).

```bash
cargo test --package sawabona-core --test revoked_key_tombstone_tests -- --test-threads=1
```

## E2E Device Lifecycle Test

Full end-to-end test against a **real running Sawabona API server**. Uses server-generated license keys, real hardware fingerprints, and the complete challenge-response-validate-device-binding pipeline.

### Test file

| File | Tests | Description |
|------|-------|-------------|
| `sawabona-core/tests/e2e_device_lifecycle_test.rs` | 1 (multi-step) | Full device lifecycle against real API |

### Prerequisites

- A Sawabona API server on `127.0.0.1:8888`. `scripts/e2e-engine.sh start`
  starts one with everything the five e2e suites need: a database whose name
  contains `test`, `SAWABONA_ENCRYPTION_KEY`, a Stripe test configuration and an
  admin key (`SAWABONA_ADMIN_API_KEY`, `e2e-admin-key` unless you set one).
- The test process needs the same `SAWABONA_ADMIN_API_KEY`, and the server's
  database in `SAWABONA_DATABASE__URL` (or `DATABASE_URL`).
- Never use `test-admin-key` as the admin key: the suites send it as the
  non-admin key and expect a 403.

### Running the E2E test

```bash
scripts/e2e-engine.sh start   # the engine, on 127.0.0.1:8888
scripts/e2e-engine.sh test    # all five e2e suites, with the same variables

# Or this suite alone, exporting the variables the script uses:
cargo test --package sawabona-core --test e2e_device_lifecycle_test -- --nocapture --test-threads=1
```

### What the E2E test covers

1. **Product + plan + license creation** via real API (server-generated keys)
2. **3 device activations** — including the real machine's hardware fingerprint (SHA-256 of machine-id, CPU, hostname, kernel)
3. **Activation limit enforcement** — 4th device correctly rejected with HTTP 403
4. **Re-validation of existing device** — does NOT increment activation count
5. **License revocation** — status changes, DB tombstone created, devices preserved
6. **Post-revocation rejection** — challenge request for revoked license fails
7. **License portability** — same real device activates on a NEW license after old one was revoked
8. **Multi-device on new license** — both real device and emulated iPhone activate on new license

### Device fingerprint computation

The test computes a real hardware fingerprint from the machine running the test:

```rust
let input = format!("{}:{}:{}:{}", machine_id, cpu_model, hostname, kernel_version);
let fingerprint = sha256_hex(input.as_bytes());
```

This ensures the test exercises the same fingerprint path that real devices use in production.

## E2E Stripe Payment Test

Full end-to-end test proving the Stripe payment → webhook → license creation → device activation pipeline.

### Test file

| File | Tests | Description |
|------|-------|-------------|
| `sawabona-core/tests/e2e_stripe_payment_test.rs` | 2 (multi-step) | Stripe payment → license; device activation on it |

### Prerequisites

- A Sawabona API server on port 8888 with Stripe test credentials
  (`SAWABONA_STRIPE_SECRET_KEY=sk_test_…`, `SAWABONA_STRIPE_WEBHOOK_SECRET`),
  an encryption key and an admin key — `scripts/e2e-engine.sh start` sets all
  of them.
- The test process reads the same `SAWABONA_ADMIN_API_KEY`, `SAWABONA_STRIPE_WEBHOOK_SECRET` and `SAWABONA_DATABASE__URL` (or `DATABASE_URL`)

### Running the E2E Stripe test

```bash
cargo test --package sawabona-core --test e2e_stripe_payment_test -- --nocapture
```

### What the test covers

1. **Stripe config verification** — confirms `stripe_config` was auto-seeded from env vars
2. **Product + plan creation** via admin API
3. **Stripe product mapping** — inserts `stripe_product_mappings` row (stripe price → sawabona product)
4. **Self-signed webhook** — crafts `invoice.payment_succeeded` payload, computes HMAC-SHA256 signature matching the StripeProvider's format
5. **License auto-creation** — webhook response includes `license_id`, license is active with correct `max_activations`
6. **Device activation** — requests geometric proof challenge, computes proof, activates a device on the payment-created license

### TestDatabase isolation note

`TestDatabase::truncate_all()` excludes provider config tables (`stripe_config`, `paddle_config`, etc.) to prevent wiping server-level configuration seeded on startup. This avoids cross-test-binary interference when integration tests and E2E tests share the same database.

## Benchmarking

Benchmarks use Criterion and are located in `benches/` directories:

```bash
# Run all benchmarks
cargo bench

# Run one benchmark target
cargo bench -p sawabona-core --bench geometry_benchmarks

# View benchmark results
# Results are in target/criterion/
```

## CI/CD Pipeline

`.github/workflows/ci.yml` runs three jobs: code quality (Clippy and Rustfmt),
unit tests, and integration tests with PostgreSQL and Redis. To save Actions
minutes it runs on demand only: put `[ci]` in the commit message, label a pull
request `ci`, or start it by hand:

```bash
gh workflow run ci.yml --ref main
```

`smoke-tests.yml` builds every binary in debug and release on the same trigger.
Benchmarks are in `benchmarks.yml` and `performance.yml`.

## Best Practices

1. **Test Organization**: Keep tests close to the code they test
2. **Naming**: Use descriptive test names that explain what is being tested
3. **Isolation**: Each test should be independent and not rely on other tests
4. **Fixtures**: Use factory functions for consistent test data
5. **Assertions**: Use specific assertions with clear error messages
6. **Mocking**: Mock external dependencies to isolate units under test
7. **Properties**: Use property-based tests for invariants and mathematical properties
8. **Performance**: Use benchmarks to detect performance regressions

## Troubleshooting

### Tests fail with database connection errors

Ensure PostgreSQL is running and accessible at the configured connection string.

### Tests timeout

Increase the timeout or check for deadlocks in the test code.

### Benchmark results vary significantly

Run benchmarks multiple times and check for system load variations.
