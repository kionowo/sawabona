# Sawabona Developer Guide

This guide is for developers who want to contribute to Sawabona, write a payment
provider, or extend the core.

## What Sawabona is

Sawabona is a licensing and payments engine written in Rust, which you can run
on your own infrastructure; one deployment serves several tenants, each with
several products. It provides:

- REST API for license management
- CLI for administrative tasks
- Plugin-based payment provider system
- Client SDKs for Rust, Python, TypeScript, Go, Java, .NET, C, C++ and Ada, each in its own `kionowo/sawabona-sdk-*` repository outside this repo (see [SDKs](../SDKS.md))
- Geometric Proof cryptographic validation

## Development Setup

### Prerequisites

- Rust 1.100, pinned in `rust-toolchain.toml` (install `rustup` from https://rustup.rs/)
- PostgreSQL 15 or 16, the versions CI runs
- Docker (optional, for containerized development)
- Git

### Clone and Build

```bash
git clone https://github.com/kionowo/sawabona.git
cd sawabona

# Copy environment template
cp .env.example .env

# Build all crates
cargo build --workspace

# Run the tests that need no database
cargo test --workspace --lib
```

### Database Setup

```bash
# Create development database
createdb sawabona_dev

# Point the engine and the CLI at it (or set it in .env)
export SAWABONA_DATABASE__URL=postgresql://user:password@localhost/sawabona_dev

# Run migrations
cargo run -p sawabona-cli -- db migrate
```

### Running the Development Server

```bash
# Terminal 1: Start API server
cargo run --bin sawabona-api

# Terminal 2: Run CLI commands (the binary is `sawabona`)
cargo run -p sawabona-cli -- --help
```

---

## Project Structure

### Workspace Crates

- **sawabona-proof** - The geometric-proof kernel (Apache-2.0; no database, no server)
- **sawabona-proof-ffi** - C ABI over the kernel
- **sawabona-core** - Domain, database and services (licences, catalogue, payments, challenges)
- **sawabona-api** - REST API server using Actix-web
- **sawabona-cli** - Command-line interface for administration (`sawabona`)

### Payment Provider Crates

Each provider is a separate crate in the `sawabona-payments/` directory, compiled
into `sawabona-api` when its cargo feature is on:

- `sawabona-payment-stripe` - Stripe payment provider
- `sawabona-payment-flutterwave` - Flutterwave payment provider
- `sawabona-payment-paypal` - PayPal payment provider
- `sawabona-payment-paddle` - Paddle (Paddle Billing) payment provider
- `sawabona-payment-mollie` - Mollie payment provider
- `sawabona-payment-pawapay` - pawaPay payment provider

---

## Payment Provider Plugin Development

### Plugin Trait

All payment providers implement the async `PaymentProviderTrait`
(`sawabona-core/src/services/payments/mod.rs`): subscriptions, checkout
sessions, webhook verification and parsing, refunds and usage reporting. Read
the trait for the current method list; most methods have a default that refuses
what the provider does not support.

### Creating a New Provider

1. Create a new crate in `sawabona-payments/`
2. Implement `PaymentProviderTrait`
3. Verify webhooks with the provider's own signature scheme
4. Add the provider to the `PaymentProvider` enum (`sawabona-core/src/services/payments/mod.rs`)
5. Register its factory at start-up (`sawabona-api/src/services/payment_bootstrap.rs`) behind a cargo feature
6. Add tests and documentation

See `sawabona-payments/payment-stripe/` for a complete example.

---

## API Development

### Adding New Endpoints

1. Define request/response types beside the handler (domain types live in `sawabona-core/src/models/`)
2. Implement handler in `sawabona-api/src/handlers/`
3. Register route in `sawabona-api/src/routes.rs`, and add it to the OpenAPI document (a test checks every route is covered)
4. Add tests in `sawabona-api/tests/`

### Database Queries

Use SQLx with bound parameters — never format request input into SQL:

```rust
let license = sqlx::query_as::<_, License>(
    "SELECT * FROM licenses WHERE id = $1"
)
.bind(license_id)
.fetch_one(&pool)
.await?;
```

---

## Testing

### Run All Tests

```bash
cargo test --workspace
```

This includes the integration suites, which need a migrated PostgreSQL database,
an encryption key and, for the `e2e_*` binaries, a running engine. Set them up as
[CONTRIBUTING.md](https://github.com/kionowo/sawabona/blob/main/CONTRIBUTING.md#integration-tests-requires-postgresql)
describes; without them, run `cargo test --workspace --lib`.

### Run Specific Test

```bash
cargo test --package sawabona-core license_validation
```

### Integration Tests

```bash
cargo test -p sawabona-core --test proof_integration_tests
```

Many integration tests need PostgreSQL; see the [Testing Guide](TESTING-GUIDE.md).

---

## Contributing

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/my-feature`
3. Make changes and add tests
4. Run `cargo fmt` and `cargo clippy`
5. Commit and push
6. Create a Pull Request

---

## Security Implementation

### Secret Encryption

Secrets stored in the database are encrypted at rest with AES-256-GCM through
the keyring in `sawabona-core/src/crypto/encryption.rs`:

```rust
use sawabona_core::crypto::Keyring;

let keyring = Keyring::from_env()?;          // SAWABONA_ENCRYPTION_KEY[_VERSION], SAWABONA_ENCRYPTION_KEYS
let sealed = keyring.seal(secret.as_bytes(), Some(row_id.as_bytes()))?;
let opened = keyring.open(&sealed, Some(row_id.as_bytes()))?;
```

See [Encryption at Rest](../security/ENCRYPTION-AT-REST.md).

### Webhook Verification

Each provider crate verifies its own webhooks with the provider's scheme (for
Stripe, the timestamped HMAC-SHA256 `Stripe-Signature` header; Mollie signs
nothing, so the payment is read back over an authenticated call instead).
Nothing is processed before verification succeeds.

### Database Security

- Use parameterized queries (SQLx)
- Enable SSL for PostgreSQL connections
- Use strong passwords
- Regular backups

---

**Need Help?**

- **GitHub Issues:** https://github.com/kionowo/sawabona/issues
- **Documentation:** https://docs.sawabona.dev

