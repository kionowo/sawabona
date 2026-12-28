# Sawabona CLI Reference

> Four providers are offered for new integrations: Stripe, Paddle, Mollie and pawaPay. PayPal and Flutterwave are being withdrawn from the offer; their existing adapters are still present in this engine version. Technical references below describe that code, not a recommendation to start a new integration.

The `sawabona` command manages a Sawabona engine's database, catalogue and
licences directly, without going through the REST API. It reads the same
configuration as the server — `config/<ENVIRONMENT>.toml` when present, then the
`SAWABONA_*` environment variables — and refuses the same mistakes the server
refuses at start-up.

Every command and option on this page is taken from the command's own
definition (`sawabona-cli/src/commands/`). `sawabona <command> --help` prints
the same, from the binary you have.

## Installation

The CLI is not published on crates.io. Build it from this repository:

```bash
cargo build --release -p sawabona-cli
# the binary is target/release/sawabona
```

The package is `sawabona-cli`; the binary it builds is **`sawabona`**. From a
checkout, without installing:

```bash
cargo run -p sawabona-cli -- <command>
```

## Quick start

```bash
export SAWABONA_DATABASE__URL=postgresql://localhost:5432/sawabona

sawabona db migrate          # create or upgrade the schema
sawabona product create      # asks for name, slug and version
sawabona plan create         # asks for product, name, tier, price
sawabona license create      # asks for product, plan, activations, duration
sawabona server start        # serve the REST API
```

`product create`, `plan create` and `license create` are interactive: they ask
for what they need on the terminal. To script the same steps, use the REST API
(see [Getting Started](../GETTING-STARTED.md)).

## Commands

| Command | What it does |
|---|---|
| `db init` | Apply the schema migrations. Same as `db migrate`. |
| `db migrate` | Apply the schema migrations. Safe to run again. |
| `db status` | Show the database's state. |
| `db seed` | Load products, plans and optional starter licences from a catalogue file. |
| `db export-catalog` | Write the catalogue currently in the database to a file. |
| `db schema-contract` | Print the schema in the format the start-up check compares against. |
| `db backup` | Dump the database with `pg_dump`. |
| `db restore` | Load a dump with `psql`. |
| `db reset` | Empty every table, then migrate. **Destroys all data.** |
| `product create` | Create a product. |
| `product list` | List products. |
| `product update` | Change a product, interactively. |
| `product reassign` | Move products to another owning tenant. |
| `product packages` | Show or replace the packages a product's licences may install. |
| `product delete` | Delete a product row. |
| `plan create` | Create a plan, interactively. |
| `plan list` | List plans. |
| `plan update` | Change a plan, interactively. |
| `plan delete` | Delete a plan row. |
| `license create` | Issue a licence, interactively. |
| `license list` | List licences. |
| `license validate` | Look a key up in the database and say whether it is active. |
| `license revoke` | Revoke a licence. |
| `license rotate-key` | Give a licence a new key and retire the old one. |
| `license transfer` | Move a licence to another tenant under a new key. |
| `server start` | Serve the REST API, in the foreground. |
| `server status` | Ask a running server's `/health`. |
| `server stop` | Print how to stop a running server. It stops nothing itself. |
| `config validate` | Load the configuration the way the server does, and connect to the database. |
| `config show` | Print the configuration in force, with the database password masked. |
| `health check` | Check the database connection and print the server and logging settings. |
| `init provider` | Copy a payment-provider starter template into a directory. |
| `key hash` | Print the Argon2id hash of an API key read from standard input. Needs no configuration. |
| `interactive run` | A menu over the commands above. `interactive start` is the same. |
| `version` | Print the CLI's version and licence. Needs no configuration. `sawabona --version` prints the version alone. |

## Database

### `db init`, `db migrate`

```bash
sawabona db migrate
```

Both apply the schema migrations, which live in
`sawabona-core/src/db/migrations.rs`. Each step checks what already exists, so
running either twice changes nothing the second time.

In production, migrate with this command, under the role that owns the schema,
and start the server with `SAWABONA_DATABASE__AUTO_MIGRATE=false`. A server
outside `development` with migrations on refuses to start — see
[Environment Variables](ENV-VARS-REFERENCE.md).

### `db status`

```bash
sawabona db status
```

### `db seed`

```bash
sawabona db seed [--catalog <file>] [--yes]
```

| Option | Meaning |
|---|---|
| `--catalog <file>` | The catalogue to load: TOML, JSON or YAML. Default `config/catalog.toml`. The shape is in `examples/catalog.example.toml`. |
| `--yes` | Seed under the anonymous default tenant without asking. Only needed when `SAWABONA_TENANCY__OWNER_TENANT` is unset; use it in scripts. |

Seeding is safe to run again.

### `db export-catalog`

```bash
sawabona db export-catalog [--output <file>]
```

Writes to `--output`, else to `SAWABONA_CATALOG_PATH`, else to
`config/catalog.toml`.

### `db schema-contract`

Print this database's objects in the schema-contract format.

The server checks its schema at start-up and refuses to serve one that does not
match the build — see `sawabona-core/src/db/schema_contract.txt`. That file is
**generated by this command**, never edited: run the migrations on an empty
database, print this, and the output IS the file.

```bash
createdb sawabona_contract_scratch
export SAWABONA_DATABASE__URL=postgres://…/sawabona_contract_scratch
sawabona db migrate
sawabona db schema-contract \
  | grep -E '^(column|constraint|index|trigger|function) ' > lines.txt
```

Then put the file's comment header back on top of `lines.txt`. The `grep` is
there because the binary's own log lines go to stdout alongside the output.

**Output:** one object per line — columns with type, nullability and default;
primary, unique, foreign and check constraints by definition; indexes with their
predicate; triggers with their enabled state; functions with their security
mode, pinned `search_path` and a digest of the definition.

- Change anything in the `audit` lines and the whole thing runs **twice** to
  settle: once to rebuild `sawabona_audit_schema_ok()` from the new lines, once
  to record the digest it then carries.
- The output is tied to the PostgreSQL major version it was generated on:
  `pg_get_indexdef` and friends are the server's own spelling. Generate it on
  the version you deploy.

### `db backup`, `db restore`

```bash
sawabona db backup [--output <file>]
sawabona db restore --input <file>
```

They run `pg_dump` and `psql`, which must be on the `PATH`. Without
`--output`, the backup is written to `sawabona_backup_<YYYYMMDD_HHMMSS>.sql` in
the current directory.

### `db reset`

```bash
sawabona db reset [--yes] [--force-production]
```

Empties every table (`TRUNCATE … CASCADE`), then applies the migrations. The
schema, its roles and its triggers stay. **Every row is lost.**

| Option | Meaning |
|---|---|
| `--yes` | Do not ask for confirmation. |
| `--force-production` | Allow it on a database this engine considers production. Refused otherwise. |

## Products

### `product create`

```bash
sawabona product create [--name <name>] [--slug <slug>] [--key-slug <code>] \
  [--version <v>] [--description <text>] [--tenant <tenant>] [--no-key]
```

Asks for the name, slug and version when they are not given.

| Option | Meaning |
|---|---|
| `--name` | Product name. |
| `--slug` | Product slug, e.g. `my-product`. |
| `--key-slug` | Short code placed in licence keys, e.g. `orc`. Without it the key carries the full slug. |
| `--version` | Version. Default `1.0.0`. |
| `--description` | Optional description. |
| `--tenant` | Owning tenant. Default `SAWABONA_TENANCY__OWNER_TENANT`, else the default tenant. The billing kill-switch acts on the owner. |
| `--no-key` | Sell the product as a usage right held by an account, with no licence key. |

### `product list`

```bash
sawabona product list [--active-only]
```

### `product update`, `product delete`

```bash
sawabona product update --id <uuid>
sawabona product delete --id <uuid>
```

`update` asks for the new values. `delete` asks for confirmation, then deletes
the row. The database refuses it while a plan or a licence still points at the
product. To retire a product that has been sold, deactivate it instead:
`PATCH /api/v1/products/{id}` with `{"is_active": false}`.

### `product packages`

```bash
sawabona product packages --slug <product> [--set <package>[,<package>…]]
```

The Python distributions a licence for this product may install from the
private package index. Without `--set`, prints them. With it, replaces the
list: name every package the product sells, not only the new one; `--set ""`
takes them all off sale. Names are stored PEP 503-normalised, each once. The
index's gateway reads the list within a minute, so a package goes on sale with
no deployment. Two products may list the same package, and a licence for
either opens it.

### `product reassign`

```bash
sawabona product reassign --to <tenant> [--from <tenant> | --slug <slug> | --all] [--yes]
```

Ownership decides whose products the billing kill-switch deactivates when a
platform subscription lapses.

| Option | Meaning |
|---|---|
| `--to` | The tenant the products move to. Required. |
| `--from` | Only move products owned by this tenant. Default: the default tenant. Ignored with `--slug` or `--all`. |
| `--slug` | Move one product, whatever its owner. |
| `--all` | Move every product, whatever its owner. It takes products away from other tenants. |
| `--yes` | Do not ask for confirmation. |

## Plans

### `plan create`

```bash
sawabona plan create [--product <slug>]
```

Asks for the plan name, the tier and the monthly price in cents. `--product`
names the product by its slug; without it the product is picked from a list of
names, where two products with close names are easy to confuse. A blank answer
to an optional question means "none".

### `plan list`

```bash
sawabona plan list [--product-id <uuid>] [--tier <tier>]
```

### `plan update`, `plan delete`

```bash
sawabona plan update --id <uuid>
sawabona plan delete --id <uuid>
```

As for products: `delete` deletes the row, which the database refuses while a
licence uses the plan. Deactivate a plan that has been sold with
`PATCH /api/v1/plans/{id}` and `{"is_active": false}`.

## Licences

### `license create`

```bash
sawabona license create [--tenant <tenant>] [--scope <word>]… \
  [--metadata <name>=<value>]… [--quantity <n>] [--environment live|test]
```

Asks, in order, for the product, the plan, the short product code for the key,
the maximum number of activations (default 1) and the duration in days (default
365). `--tenant` sets the tenant segment of the key and the licence's owner;
the default is `SAWABONA_TENANCY__DEFAULT_TENANT`.

`--scope` (repeatable) says what of the product the licence covers, in your own
words; omitted, it covers the whole product. `--metadata name=value`
(repeatable) records a fact about the licence and `--quantity` how many of your
unit were bought. All three are signed into the offline token, as with
`POST /api/v1/licenses`.

`--environment` says whether the licence is a real one (`live`) or a sandbox
one (`test`). Without it the CLI takes its own configuration's answer, which is
`test` everywhere but a production config: **an operator issuing a sale from a
workstation passes `--environment live`**, or a live API key will neither list
the licence nor sign its offline token.

The plaintext key is printed **once**, with the licence's id. Only its hash is
stored.

The product and the plan must be active, and the plan must belong to the
product — the same rules as `POST /api/v1/licenses`.

### `license list`

```bash
sawabona license list [--status <status>]
```

`--status` is one of `active`, `revoked`, `suspended`, `expired`,
`pending_activation`.

### `license validate`

```bash
sawabona license validate --key <key>
```

Looks the key up and says whether the licence is active and in date. It runs no
geometric proof and records no device: it reads the database, nothing more. A
client validates through an SDK.

### `license revoke`

```bash
sawabona license revoke --key <key>
```

Sets the licence to `revoked` and records a tombstone for the key, so the same
key can never be imported again.

### `license rotate-key`

```bash
sawabona license rotate-key --key <key> [--yes]
```

Gives the licence a new key, keeping its tenant, product and environment, and
tombstones the old one. The new key is printed once.

### `license transfer`

```bash
sawabona license transfer (--from-key <key> | --from-id <uuid>) --to-tenant <tenant> \
  [--reason <text>] [--yes]
```

Moves a licence to another tenant. The licence gets a new key carrying the new
tenant; the old key stops working. `--reason` is recorded in the audit trail
(default `transferred via CLI`).

## Server

### `server start`

```bash
sawabona server start
```

Serves the REST API in the foreground, exactly as the `sawabona-api` binary
does: same initialisation, same background tasks. It binds
`SAWABONA_SERVER__HOST`:`SAWABONA_SERVER__PORT`.

### `server status`

```bash
sawabona server status
```

Calls `/health` on the configured host and port and prints the answer.

### `server stop`

Prints how to stop a server started in a terminal (Ctrl-C, or `pkill`). It
sends no signal itself.

### Running the API binary directly

```bash
cargo run -p sawabona-api
```

The OpenAPI document is at `/api-docs/openapi.json`, served to an
engine-operator key only unless `SAWABONA_SERVER__PUBLIC_API_DOCS=true`. With
that set, Swagger UI is also at `/swagger-ui/index.html` when the `swagger-ui`
feature is on — it is a default feature of `sawabona-api`, so build without
default features to remove it.

## Configuration and health

### `config validate`

```bash
sawabona config validate
```

Loads the configuration through the same function the server uses, so it
refuses what the server would refuse at start-up: a placeholder JWT secret
outside development, a missing edge secret, migrations on boot in production,
and the rest. Then it connects to the database.

Run it before a deployment, with the deployment's variables.

### `config show`

```bash
sawabona config show
```

### `health check`

```bash
sawabona health check
```

Connects to the database and prints the server and logging settings. It
prints `✗ Some health checks failed` when the database does not answer, but
exits with status 0 either way: read the output, not the exit code.

## Templates and the interactive menu

### `init provider`

```bash
sawabona init provider --provider <slug> [--output <dir>]
```

Copies `templates/sawabona-starter-<slug>/` into `--output` (default: the
current directory). Run it from the root of a checkout of this repository: the
templates are read from `templates/` there. Templates exist for `stripe`,
`paddle`, `mollie`, `paypal` and `flutterwave`.

### `interactive run`

```bash
sawabona interactive run
```

A menu over the commands above.

## API keys

### `key hash`

```bash
printf '%s' "$KEY" | sawabona key hash
```

Prints the Argon2id hash of the key read from standard input; at a terminal it
asks for the key at a hidden prompt. Put the printed hash where the key was
(for example in `SAWABONA_API_KEYS__ADMIN_KEYS`): the engine accepts a hash or
the plaintext in its key lists. The same key hashes differently each time (a
random salt), and every hash of it verifies. It needs no configuration and no
database.

## Payment providers

There is no CLI command for payment providers. They are configured with
environment variables and through the Admin REST API
(`/api/v1/admin/payments/providers`). To test one:

```bash
curl -X POST -H "Authorization: ApiKey <admin-key>" \
  http://localhost:8000/api/v1/admin/payments/providers/stripe/test
```

See the [Payment Provider Integration Guide](../guides/PAYMENT-PROVIDER-INTEGRATION.md).

## Environment variables

The CLI reads the server's variables. The full list, with defaults, is in
[Environment Variables](ENV-VARS-REFERENCE.md). The one every command needs is
`SAWABONA_DATABASE__URL`.

## Troubleshooting

### The database does not answer

```bash
sawabona health check
sawabona config show      # which URL is in force, password masked
```

### The server refuses to start

```bash
sawabona config validate  # the same checks, with the reason printed
SAWABONA_LOGGING__LEVEL=debug sawabona server start
```

### A key is not found

```bash
sawabona license validate --key <key>
```

Keys are case-sensitive. A key from another environment, or minted by another
engine, is not in this database.
