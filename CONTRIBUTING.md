# Contributing to Sawabona

Thank you for considering a contribution to the Sawabona licensing platform.

## Prerequisites

- **Rust toolchain**: 1.100, pinned in `rust-toolchain.toml` — `rustup` (https://rustup.rs/) installs it on the first build
- **PostgreSQL**: 15 or 16, the versions CI runs (for integration tests)
- **openssl** (or any source of 32 random bytes): for the encryption key the
  integration tests need
- **sccache** (optional): for faster rebuilds

## Development Setup

```bash
# 1. Clone and configure
git clone https://github.com/kionowo/sawabona.git
cd sawabona
cp .env.example .env
# Edit .env with your PostgreSQL credentials

# 2. Build the workspace
cargo build --workspace

# 3. Run the tests that need nothing else
cargo test --workspace --lib
```

## Testing

### Unit Tests (no DB required)

```bash
cargo test --workspace --lib   # every crate's unit tests
cargo test --workspace --doc   # the examples in the documentation
```

**Not `cargo test --workspace` on its own.** That also runs every integration
binary under `*/tests/`, which needs a database — and five of them a running
engine. Without one you get hundreds of failures, every one of them
"cannot reach the test database", which say nothing about your change.

### Integration Tests (requires PostgreSQL)

Three things, all of which CI does for you and none of which the tests do for
themselves:

```bash
# 1. A database of your own (see below for why), its name containing `test`
createdb sawabona_test_<your-checkout>
export DATABASE_URL="postgresql://postgres:postgres@localhost:5432/sawabona_test_<your-checkout>"
export SAWABONA_DATABASE__URL="$DATABASE_URL"

# 2. An encryption key: provider credentials and webhook secrets are stored
#    encrypted, and a test that stores one fails without it
export SAWABONA_ENCRYPTION_KEY="$(openssl rand -base64 32)"

# 3. The schema. `sawabona-core`'s tests build their own, but the
#    `sawabona-api` suites expect a migrated database and fail with
#    "relation \"products\" does not exist" on an empty one
cargo run -p sawabona-cli -- db migrate

cargo test --workspace   # the five e2e_* binaries also need an engine: see below
```

Checked on PostgreSQL 16 from an empty database: the migration creates the
schema, and `package_entitlement_tests`, `authorization_boundary_tests`,
`license_admin_routes_tests` and `usage_tracking_tests` — the suites that fail
without steps 2 and 3 — pass in full.

**Give your checkout its own database.** These tests `TRUNCATE` shared tables,
and cargo runs test binaries concurrently — so two people (or two worktrees, or
an agent and a human) pointed at one `sawabona_test` produce failures that
describe nothing:

```
Key (plan_id)=(1831306e-…) is not present in table "plans"
```

That plan *was* created, a few milliseconds earlier, by the test that is now
failing. Another binary emptied the table in between. The failure names a
foreign key and the cause is two runs sharing a database.

`#[serial]` does not fix it: it serialises within one binary, and this is
across them. Name a database per checkout instead — it must contain `test`, or
the harness refuses to run (`assert_disposable`), which is what keeps a stray
`cargo test` from emptying your development data. That is what step 1 above
does.

**Never run the migrations for each test.** A full schema build costs tens of
seconds; a suite that did one per case (`schema_drift_refuses_startup` has
dozens) would spend a quarter of an hour building schemas for assertions that
take milliseconds. A test that needs a fresh, migrated database clones one:
`sawabona-core/tests/common/template.rs` keeps one migrated template per
migration set (named `sawabona_test_tmpl_<digest of migrations.rs>`) and
`clone_into` copies it with `CREATE DATABASE … TEMPLATE …`. `common/db.rs` uses
it for each binary's database, and the api suite includes the same file with
`#[path]`. When clones make cases fast, cap how many hold a database at once —
PostgreSQL accepts 100 connections by default, and each engine `init` opens a
pool.

### HTTP E2E Tests (require a running engine)

The five `sawabona-core/tests/e2e_*.rs` binaries drive the real
HTTP API on `127.0.0.1:8888`. **Without an engine they fail**, printing the
commands to start one — they never report a pass they did not earn.

`scripts/e2e-engine.sh` provides what they need — a database whose name
contains `test`, an encryption key, a Stripe test configuration, and the same
admin key on both sides — and runs them:

```bash
scripts/e2e-engine.sh start   # build, migrate, serve on 127.0.0.1:8888
scripts/e2e-engine.sh test    # the five suites, one at a time
scripts/e2e-engine.sh stop
```

Never make `test-admin-key` the admin key (`SAWABONA_ADMIN_API_KEY`): the
suites send it as the *non-admin* key and expect a 403. CI starts its own engine
before the integration job. Locally, run them as above, or leave them out
explicitly (`--lib`, or `--test <name>` for the binaries you want).

### CLI E2E Tests

```bash
./sawabona-cli/tests/cli_e2e_test.sh
```

### Python

Python apps use the **`sawabona-sdk-py`** SDK, published on PyPI as
`sawabona-sdk`. A build from its repository carries the native proof kernel,
so it needs `maturin` and a Rust toolchain — see `docs/SDKS.md`.

### Coverage

```bash
cargo tarpaulin -p sawabona-core --skip-clean --out Stdout
```

## Code Style

- **Format**: `cargo fmt --workspace` (run before committing)
- **Lint**: `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- **Commit messages**: Use conventional commits (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`)

## Pull Request Process

1. Fork the repository and create a feature branch
2. Make your changes with tests
3. Ensure `cargo fmt`, `cargo clippy`, and `cargo test` all pass
4. Open a PR against `main` with a clear description
5. Address review feedback

### If your change adds a migration, say so in the PR

Outside development the engine runs with `SAWABONA_DATABASE__AUTO_MIGRATE=false`:
it connects as `sawabona_app`, a role with no DDL rights, so that the audit
trigger on `licenses` is one the application cannot switch off. See
`scripts/sql/README.md`.

The consequence is easy to miss: **a merged migration does not reach a deployed
database by itself**. Someone has to run `sawabona db migrate` under the owning
account before the new server starts — so say in the PR that it carries one.

Local development is unaffected: the flag defaults to `true`.

## What to Contribute

- Bug fixes and test coverage improvements
- Payment provider plugins (see `sawabona-payments/`)
- Documentation improvements
- Performance optimizations
- CLI UX enhancements

## Security

If you discover a security vulnerability, **do not open a public issue**. Report it privately to support@sawabona.dev — see [SECURITY.md](SECURITY.md).

## Documentation Freshness Policy

Whenever a code change alters public-facing behaviour — request/response
schemas, CLI flags, env vars, endpoint paths, auth headers, or deployment
requirements — the corresponding documentation **must** be updated in the
same PR. A document that carries a `Last Updated:` header gets it bumped to
the PR merge date (ISO-8601, `YYYY-MM-DD`).

Targets that almost always need a bump:

- `docs/reference/API-REFERENCE.md`
- `docs/reference/CLI-REFERENCE.md`
- `docs/REFERENCE.md`
- `docs/payments.md`
- Any deployment guide under `docs/guides/`

Reviewers should block PRs that change `sawabona-api/src/handlers/*.rs`
or `sawabona-cli/src/commands/*.rs` without a matching docs update.

Part of this is enforced by tests rather than review: the route table in
`API-REFERENCE.md` is compared with the router
(`docs_route_table_matches_the_router`), every refusal code the engine raises
must appear in `REFUSAL-CODES.md` (`refusal_codes_are_published`), and every
setting the engine reads must appear in `ENV-VARS-REFERENCE.md`
(`env_vars_are_published`). `mkdocs build --strict` fails on a broken link and on
a document under `docs/` that the nav does not publish.

## License

By submitting a pull request, you agree that your contributions will be licensed under the licence of the crate they touch — BUSL-1.1 for the
engine, Apache-2.0 for the proof kernel (`sawabona-proof`, `sawabona-proof-ffi`).
