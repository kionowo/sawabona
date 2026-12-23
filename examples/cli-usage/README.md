# CLI Usage Examples

Common operations with the `sawabona` CLI. The CLI talks to the database
directly, so it needs `SAWABONA_DATABASE__URL` (from the environment or a `.env`
in the current directory), not a running server.

From a checkout, replace `sawabona` below with `cargo run -p sawabona-cli --`.

## Database

```bash
# Create or update the schema (run it as the role that owns the tables)
sawabona db migrate
sawabona db status

# Seed your catalogue. It is yours and is not shipped: copy the example,
# describe your own products, and point the seed at it. Set
# SAWABONA_TENANCY__OWNER_TENANT first, or the seed asks before putting the
# catalogue in the anonymous default tenant (--yes skips the question).
cp examples/catalog.example.toml config/catalog.toml
sawabona db seed --catalog config/catalog.toml

# Set SAWABONA_CATALOG_PATH and the file rewrites itself whenever a CLI command
# changes a product or a plan. `db status` reports it as stale when something
# changed through the API instead. Regenerate at any time:
sawabona db export-catalog

# Backup and restore
sawabona db backup --output sawabona.backup
sawabona db restore --input sawabona.backup

# Reset (destructive; refused on a production database without --force-production)
sawabona db reset
```

## Products and plans

```bash
sawabona product create --name "My App" --slug my-application --key-slug myapp
sawabona product list --active-only
sawabona product update --id <product-id>     # prompts for the new values
sawabona product delete --id <product-id>

sawabona plan create --product my-application # prompts for the plan's fields
sawabona plan list --product-id <product-id>
sawabona plan update --id <plan-id>
sawabona plan delete --id <plan-id>
```

The key slug is the product segment of every licence key: 1-8 characters,
lowercase letters, digits and inner hyphens.

## Licences

```bash
# Prompts for the product and the plan. Say --environment live for a real sale:
# the CLI defaults to test outside a production configuration.
sawabona license create --environment live
sawabona license create --environment test --quantity 10 --metadata application=payroll

sawabona license list --status active
sawabona license validate --key "saw_default-tenant_myapp_live_…"
sawabona license revoke --key "saw_default-tenant_myapp_live_…"
sawabona license rotate-key --key "saw_default-tenant_myapp_live_…"
sawabona license transfer --from-key "saw_…" --to-tenant acme
```

The plaintext key is printed once, at creation or rotation; only its hash is
stored.

## Payment providers

The CLI writes a provider's starter template; the provider itself is configured
on the server, from the environment at start-up (`SAWABONA_STRIPE_SECRET_KEY`,
…) or through `PUT /api/v1/admin/payments/providers/{provider}`.

```bash
# From the repository root: it copies templates/sawabona-starter-<provider>/
# and points the copy's dependencies at this checkout.
sawabona init provider --provider stripe --output ../my-stripe-integration
```

## Troubleshooting

```bash
sawabona config validate     # refuses a bad configuration and says why
sawabona config show
sawabona health check
RUST_LOG=debug sawabona license list
```

See the [CLI reference](../../docs/reference/CLI-REFERENCE.md) for every command
and option.
