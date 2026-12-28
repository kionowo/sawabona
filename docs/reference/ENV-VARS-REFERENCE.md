# Environment Variables

> Four providers are offered for new integrations: Stripe, Paddle, Mollie and pawaPay. PayPal and Flutterwave are being withdrawn from the offer; their existing adapters are still present in this engine version. Technical references below describe that code, not a recommendation to start a new integration.

Every setting the Sawabona engine reads, where it reads it from, and its
default. A test (`sawabona-core/tests/env_vars_are_published.rs`) fails the
build when the engine reads a setting this page does not name.

## How the engine reads its settings

The engine (`sawabona-api`, and the `sawabona` CLI) builds its configuration
from these sources, each overriding the one before:

1. The defaults built into the binary.
2. `config/default.toml`, then `config/<ENVIRONMENT>.toml`, relative to the
   working directory, each when the file exists. `ENVIRONMENT` defaults to
   `development`, so a checkout reads `config/development.toml`. The Docker
   image ships no `config/` directory.
3. Variables named `SAWABONA_<SECTION>__<FIELD>`, with **two** underscores
   between the section and the field: `SAWABONA_SERVER__PORT` sets `server.port`.
   A `.env` file in the working directory is loaded into the environment first,
   without overriding a variable already set.

A variable with one underscore where two are expected sets nothing, silently.
`SAWABONA_SERVER_ENVIRONMENT` and `SAWABONA_ENVIRONMENT` are the two the engine
checks for: set to a value that disagrees with `SAWABONA_SERVER__ENVIRONMENT`,
the server refuses to start and names the right spelling.

Some settings are read straight from the environment instead, under names with
a single underscore. They are listed separately below.

### Secrets from files: `_FILE`

**Every** `SAWABONA_<NAME>` variable can be given as
`SAWABONA_<NAME>_FILE` instead: the path of a file whose content is the value,
with one trailing newline removed. `SAWABONA_ENCRYPTION_KEY_FILE=/run/secrets/encryption-key`
sets `SAWABONA_ENCRYPTION_KEY`.

This is how secrets should reach the engine. An environment variable shows in
`docker inspect` and `kubectl describe pod`, is inherited by every child
process and lands in crash reports; Docker and Kubernetes secrets are mounted
as files. `examples/self-hosted-deployment/` and `deploy/kubernetes/` pass
every secret this way.

Two cases refuse to start, rather than guess:

- both `SAWABONA_<NAME>` and `SAWABONA_<NAME>_FILE` are set;
- the file named by a `_FILE` variable cannot be read.

## Server, database and logging

Only the database URL is required. The rest has a default built into the
binary, so `sawabona` runs from any folder with nothing but
`SAWABONA_DATABASE__URL`: development, on this machine. The Docker image sets
the first three for a server others reach.

| Variable | Default | In the image | Description |
|---|---|---|---|
| `SAWABONA_SERVER__ENVIRONMENT` | `development` | `production` | `development`, `staging` or `production`. Everything that behaves differently outside development reads this: the JWT-secret guard, the edge-secret guard, the refusal to migrate on boot. Development listens on this machine only. |
| `SAWABONA_SERVER__HOST` | `127.0.0.1` | `0.0.0.0` | Address to bind. In `development` it must be this machine (`127.0.0.1`, `::1` or `localhost`), or the server refuses to start: development accepts the public keys of `config/development.toml`, one of them admin. |
| `SAWABONA_SERVER__PORT` | `8000` | `8000` | Port to bind. |
| `SAWABONA_SERVER__PUBLIC_API_DOCS` | `false` | — | `true` serves the OpenAPI description (`/api-docs/openapi.json`) to anyone and mounts Swagger UI. Off, the description is for an engine-operator key only (`Authorization: ApiKey <admin key with no tenant or product scope>`) and Swagger UI is not mounted. It maps every route, `/admin` included: turn it on for a development engine, not one others reach. |
| `SAWABONA_DATABASE__URL` | — (required) | — | PostgreSQL connection string. |
| `SAWABONA_DATABASE__MAX_CONNECTIONS` | `10` | — | Connection pool size. |
| `SAWABONA_DATABASE__CONNECTION_TIMEOUT` | `30` | — | Seconds to wait for a connection. |
| `SAWABONA_LOGGING__LEVEL` | `info` | — | `trace`, `debug`, `info`, `warn` or `error`. `RUST_LOG`, when set, takes precedence (the image sets `RUST_LOG=info`). |
| `SAWABONA_LOGGING__JSON` | `false` | — | `true` for one JSON object per log line. |

## Database

| Variable | Default | Description |
|---|---|---|
| `SAWABONA_DATABASE__AUTO_MIGRATE` | `true` | Apply the schema migrations at start-up. Migrating needs a role that can drop tables and disable triggers, including the audit trigger. **Outside `development` the server refuses to start with this on**, unless `SAWABONA_DATABASE__ALLOW_STARTUP_MIGRATIONS=true`. In production, set it to `false`, migrate with `sawabona db migrate` under the owning role, and connect the server as the restricted `sawabona_app` role. See `scripts/sql/README.md`. |
| `SAWABONA_DATABASE__ALLOW_STARTUP_MIGRATIONS` | `false` | The emergency override for the refusal above. Read directly from the environment. |

## Secrets and keys

| Variable | Default | Description |
|---|---|---|
| `SAWABONA_JWT__SECRET` | `change-me-in-production` | Signs the licence tokens `/validate` returns. Outside `development` the server refuses to start with the default or a known placeholder. |
| `SAWABONA_ENCRYPTION_KEY` | — | Base64 of 32 bytes. Encrypts payment-provider secrets and other secrets at rest. The old `ENCRYPTION_KEY` name is rejected at start-up with an error naming this variable. Read directly. |
| `SAWABONA_ENCRYPTION_KEY_VERSION` | `1` | The version number of the current key. Read directly. |
| `SAWABONA_ENCRYPTION_KEYS` | (empty) | Previous keys, still able to decrypt: `<version>:<base64>` entries, comma-separated. New writes use the current key. Read directly. See [Encryption at rest](../security/ENCRYPTION-AT-REST.md). |
| `SAWABONA_CATALOG__SIGNING_KEY_B64` | (unset) | Base64 of the 32-byte Ed25519 seed that signs entitlements and catalogue snapshots. |
| `SAWABONA_CATALOG__SIGNING_KEY_ID` | the built-in default | The `kid` advertised in signed envelopes and on the public-key endpoint, so a client can pin several keys across a rotation. |
| `SAWABONA_CATALOG__REQUIRE_SIGNING` | `false` | When `true`, the signing key becomes mandatory (no start without it) and `/validate` never answers unsigned. Turn it on once every client in the field pins the public key. |
| `SAWABONA_CATALOG__READ_TOKEN_REQUIRED` | `false` | When `true`, the catalogue snapshot endpoint requires `Authorization: ReadToken <token>`. |
| `SAWABONA_CATALOG__MAX_PLANS` | `10000` | A product with more plans than this is refused (503) instead of being signed into one unbounded snapshot. |
| `SAWABONA_CATALOG__MAX_PRODUCTS_PER_TENANT` | `1000` | Products one organisation may hold. Creating one more is refused with 409 `catalogue_full`; delete a product nothing points at, or raise this. |

## API keys

Lists are comma-separated.

**Store the hash, not the key.** Every entry below — in every list, in
`SAWABONA_ADMIN_API_KEY` and in `key_tenants` — may be the key's Argon2id hash
instead of the key: `printf '%s' "$KEY" | sawabona key hash` prints it
(`$argon2id$v=19$m=19456,t=2,p=1$…`). The commas inside a hash are understood;
a list may mix hashes and plaintext keys. A plaintext entry still works, and the
engine warns at start-up, naming the variable that holds it (never the value).
A value that starts with `$` and is not a complete Argon2id hash stops the start
rather than being compared as plaintext. In a docker-compose `.env` or a shell,
quote the hash or write `$$`, or the `$argon2id` part is expanded away.

| Variable | Default | Description |
|---|---|---|
| `SAWABONA_API_KEYS__REQUIRE_HASHED` | `false` | `true`: refuse to start while any key above is stored in plaintext. Turn it on once every key is a hash. |
| `SAWABONA_API_KEYS__KEYS` | (empty) | Every API key the door lets through. |
| `SAWABONA_API_KEYS__ADMIN_KEYS` | (empty) | Admin-tier keys. Management routes check this list as well as `KEYS`. |
| `SAWABONA_ADMIN_API_KEY` | (unset) | One admin key, added to both lists above. Set and empty, it grants nothing and the server says so. Read directly. |
| `SAWABONA_API_KEYS__TEST_KEYS` | (empty) | Keys, among `KEYS`, that act in the test/sandbox environment. |
| `SAWABONA_API_KEYS__READONLY_KEYS` | (empty) | Keys, among `KEYS`, restricted to reading. |
| `SAWABONA_API_KEYS__PRODUCT_KEYS` | (empty) | Keys confined to a set of products, as `<key>:<slug>[+<slug>…]` entries. A set rather than one slug because a bundle is sold per member. A product key acts for any tenant on resources of those products only, and administers their prices, plan schemas and delivery endpoints. Everything else admin-tier is refused, whatever tenant `X-Act-As-Tenant` names. A key in both this list and `ADMIN_KEYS` refuses to start. |
| `SAWABONA_API_KEYS__SERVICE_KEYS` | (empty) | Keys presented by another machine — a gateway, a worker. The only difference: the TOTP second factor is skipped, because nobody is at a keyboard. Every `PRODUCT_KEYS` entry counts without being listed; an admin key a gateway holds must be named here, or every call from it answers 401 once TOTP is on. |
| `api_keys.key_tenants` | (empty) | Binds a key to one tenant: a bound key's tenant comes from the credential, and an `X-Tenant-Id` naming another is refused. A table, so it is set in the TOML file, not through a variable. |

## Security

| Variable | Default | Description |
|---|---|---|
| `SAWABONA_SECURITY__EDGE_SECRET` | (unset) | The secret the CDN and the consoles send in `X-Edge-Auth`. Set, a request that carries neither it nor an internal host is refused with 403 `edge_required`, so the platform hostname behind the CDN is not a second door. **Required** outside `development` (32+ characters, no placeholder). |
| `SAWABONA_SECURITY__INTERNAL_HOSTS` | (empty) | Host names only the private network can present (the `Host` header, port ignored), e.g. `engine.internal`. A request naming one from a non-routable peer needs no edge secret. |
| `SAWABONA_SECURITY__TRUSTED_PROXIES` | (empty) | Peer IPs allowed to set `X-Forwarded-For`. A request that came through the CDN is keyed on `CF-Connecting-IP` instead and needs none of this. |
| `SAWABONA_SECURITY__ENABLE_TOTP` | `false` | Require `X-TOTP-Code` on management API-key requests from a person. Licence tokens are untouched. |
| `SAWABONA_SECURITY__TOTP_SECRET` | (unset) | Base32 TOTP secret. **Required** when `ENABLE_TOTP` is on; a placeholder refuses to start. Generate: `python -c "import base64,os; print(base64.b32encode(os.urandom(20)).decode())"`. |
| `SAWABONA_SECURITY__ENABLE_IP_WHITELIST` | `false` | Accept management API keys only from `ALLOWED_IPS`. Applies to service keys too. |
| `SAWABONA_SECURITY__ALLOWED_IPS` | (empty) | Literal IPv4 or IPv6 addresses. Host names and CIDR ranges are not resolved. On with an empty or unparseable list, the server refuses to start. |
| `SAWABONA_CORS__ALLOWED_ORIGINS` | `http://localhost:3000,http://localhost:8000` | Origins a browser may call from. An empty list allows any origin — for development only. |

## Rate limiting

| Variable | Default | Description |
|---|---|---|
| `SAWABONA_RATE_LIMIT__ENABLED` | `true` | Per-client-IP rate limiting. |
| `SAWABONA_RATE_LIMIT__REQUESTS_PER_SECOND` | `100` | Sustained rate per client IP. |
| `SAWABONA_RATE_LIMIT__BURST_SIZE` | `50` | Requests allowed in a burst. |
| `SAWABONA_RATE_LIMIT__MAX_TRACKED_KEYS` | `100000` | Most client IPs tracked at once; the least recently seen is dropped first. |
| `SAWABONA_RATE_LIMIT_IPV6_PREFIX` | `64` | IPv6 clients are counted per prefix of this length (0–128), so one host cannot rotate through its /64. Read directly. |

## Several copies of the engine

One copy needs nothing here. For several behind one address, point every copy
at the same Redis: they then share their rate limit (one budget per client,
not one per copy) and their pending geometric-proof challenges (a challenge
issued by one copy is answered by any other). If Redis stops answering, each
copy enforces the limit on its own until it is back: a request waits at most
1 s for an unanswering Redis, after which the copy stops asking it for 5 s.

| Variable | Default | Description |
|---|---|---|
| `SAWABONA_REDIS__URL` | (unset) | `redis://[:password@]host:port`. Unset, the engine keeps both in its own memory and must run as one copy. |
| `SAWABONA_REDIS__KEY_PREFIX` | `sawabona` | Prefix of every key the engine writes (`<prefix>:rate:…`, `<prefix>:challenge:…`), so two deployments can share one Redis. |

## Tenancy and licence keys

| Variable | Default | Description |
|---|---|---|
| `SAWABONA_TENANCY__DEFAULT_TENANT` | `DEFAULT_TENANT_ID`, else `default-tenant` | The tenant a request with no `X-Tenant-Id` acts for. |
| `SAWABONA_TENANCY__OWNER_TENANT` | (unset) | The tenant that owns the operator's own products, the ones `sawabona db seed` creates. Unset, they land on the default tenant — and the billing kill-switch would take them down with any lapsed ISV sitting there. |
| `DEFAULT_TENANT_ID` | `default-tenant` | The fallback for the two default-tenant settings above when they are unset. Read directly. |
| `SAWABONA_LICENSE__PREFIX` | `saw` | First segment of every key. |
| `SAWABONA_LICENSE__KEY_LENGTH` | `20` | Random hex characters in a key: even, 16 to 512. Applies to keys minted after the change. |
| `SAWABONA_LICENSE__DEFAULT_TENANT` | as `TENANCY__DEFAULT_TENANT` | Tenant segment of a key minted with no tenant given. |
| `SAWABONA_GPV__ENABLED` | `true` | Global switch for the second proof factor. Off, it is never required, whatever a product says. |

## Challenges, leases and background tasks

| Variable | Default | Description |
|---|---|---|
| `SAWABONA_CHALLENGE__CONFIG_PATH` | (unset) | A challenge configuration YAML. The bundled one is `sawabona-core/config/challenges/default.yaml`. |
| `SAWABONA_CHALLENGE__CLEANUP_INTERVAL_SECS` | `540` | How often expired challenges held in memory are purged (without `SAWABONA_REDIS__URL`). |
| `SAWABONA_LEASE__REAPER_INTERVAL_SECS` | `300` | How often expired floating-licence leases are released. |

## Outgoing webhooks

| Variable | Default | Description |
|---|---|---|
| `SAWABONA_WEBHOOKS__DISPATCHER_INTERVAL_SECS` | `15` | Seconds between delivery sweeps. |
| `SAWABONA_WEBHOOKS__BATCH_SIZE` | `100` | Deliveries handled per sweep. |
| `SAWABONA_WEBHOOKS__MAX_ATTEMPTS` | `8` | Attempts before a delivery is parked as `dead`. |
| `SAWABONA_WEBHOOKS__BASE_BACKOFF_SECS` | `30` | First retry delay; it doubles at each attempt. |
| `SAWABONA_WEBHOOKS__BACKOFF_CAP_SECS` | `21600` | Longest retry delay. |
| `SAWABONA_WEBHOOKS__REQUEST_TIMEOUT_SECS` | `10` | Per-request timeout. |
| `SAWABONA_WEBHOOKS__MAX_CONCURRENCY` | `16` | Deliveries in flight at once. |
| `SAWABONA_WEBHOOKS__MAX_PER_HOST` | `4` | Deliveries in flight to one host at once. |
| `SAWABONA_WEBHOOKS__CLAIM_LEASE_SECS` | `300` | How long a worker owns a claimed delivery before another may take it. |
| `SAWABONA_WEBHOOKS__LICENSE_EXPIRY_INTERVAL_SECS` | `600` | Seconds between sweeps announcing `license.expired` for subscription licences whose `expires_at` passed unrenewed. `0` disables it — and with it the only announcement a Mollie subscription's end gets. |
| `SAWABONA_WEBHOOKS__LICENSE_EXPIRY_BATCH_SIZE` | `200` | Licences announced per expiry sweep at most; the rest wait for the next sweep. |
| `SAWABONA_WEBHOOK_PRIVATE_DESTINATIONS` | (empty) | Comma-separated `host:port` pairs the SSRF guard admits despite a private address or a port outside 80/443, e.g. `billing-gateway.internal:8000`. **Exact pairs, port required.** An origin (`http://host:port`) is accepted as another spelling; a suffix, a wildcard, a path or userinfo is refused by name. A list that does not parse refuses the start. Read directly. |

## Incoming payment webhooks and retention

| Variable | Default | Description |
|---|---|---|
| `SAWABONA_WEBHOOK_INGEST__PURGE_INTERVAL_SECS` | `3600` | Seconds between purge sweeps. |
| `SAWABONA_WEBHOOK_INGEST__IP_RETENTION_DAYS` | `90` | Days an IP address is kept on devices and validation logs. |
| `SAWABONA_WEBHOOK_INGEST__DEAD_LETTER_RETENTION_DAYS` | `30` | Days an undeliverable payment webhook (encrypted) is kept. |
| `SAWABONA_WEBHOOK_PROCESSING_STALE_SECS` | `900` | After this, a webhook a crashed worker left half-processed may be taken by a redelivery. Read directly. |
| `SAWABONA_RETENTION__SWEEP_INTERVAL_SECS` | `21600` | Seconds between retention sweeps. `0` disables them. |
| `SAWABONA_RETENTION__AUDIT_LOG_DAYS` | `0` | Days a validation/audit row is kept. `0` keeps it for ever. |
| `SAWABONA_RETENTION__QUOTA_EVENTS_DAYS` | `0` | Days a usage row is kept **after its period has ended**. `0` keeps it for ever. Counted from the period's end, because deleting inside an open period would give the quota back. |
| `SAWABONA_RETENTION__BATCH_SIZE` | `10000` | Rows deleted per statement. |
| `SAWABONA_RETENTION__MAX_ROWS_PER_SWEEP` | `1000000` | Rows deleted per table per sweep; a backlog drains over several sweeps. |
| `SAWABONA_RETENTION__WARN_ABOVE_ROWS` | `1000000` | At start-up, a table above this many rows and never pruned is reported. |

## Payments

Provider secrets are read at start-up only while the database holds no
configuration for that provider; they are then encrypted with the encryption
key and stored. From then on the stored copy is what the engine uses, and
changing the variable has no effect: change the copy through the Admin API.
All are read directly, except the two `SAWABONA_PAYMENT_HTTP__*` timeouts,
which are ordinary settings.

| Variable | Description |
|---|---|
| `SAWABONA_PAYMENT_PROVIDERS` | Providers to register, comma-separated, from `stripe, flutterwave, paypal, paddle, mollie, pawapay`. Default `stripe`. A name not on that list, or one the binary was not built with, stops the server. **Not** `SAWABONA_ENABLED_PAYMENT_PROVIDERS`, which nothing reads. |
| `SAWABONA_STRIPE_SECRET_KEY`, `SAWABONA_STRIPE_WEBHOOK_SECRET` | Stripe. |
| `SAWABONA_FLUTTERWAVE_SECRET_KEY`, `SAWABONA_FLUTTERWAVE_WEBHOOK_SECRET` | Flutterwave. |
| `SAWABONA_PAYPAL_SECRET_KEY`, `SAWABONA_PAYPAL_PUBLIC_KEY`, `SAWABONA_PAYPAL_WEBHOOK_SECRET` | PayPal. The secret key is `client_id:client_secret`, the pair in one value; the webhook secret is the webhook's id, which PayPal verifies each delivery against. The public key is stored but not read by the provider. Sandbox credentials need `SAWABONA_PAYMENT__PAYPAL__BASE_URL=https://api-m.sandbox.paypal.com`. |
| `SAWABONA_PADDLE_API_KEY`, `SAWABONA_PADDLE_WEBHOOK_SECRET` | Paddle Billing. |
| `SAWABONA_MOLLIE_API_KEY`, `SAWABONA_MOLLIE_NOTIFICATION_URL` | Mollie. Mollie signs nothing and is told where to call back on each payment, so without the URL a payment succeeds and no licence is issued; checkout refuses until it is set. |
| `SAWABONA_PAWAPAY_API_TOKEN`, `SAWABONA_PAYMENT__PAWAPAY__DEFAULT_COUNTRY` | pawaPay, and the country used when a checkout names none. |
| `SAWABONA_PAYMENT__STRIPE__BASE_URL`, `SAWABONA_PAYMENT__FLUTTERWAVE__BASE_URL`, `SAWABONA_PAYMENT__PAYPAL__BASE_URL`, `SAWABONA_PAYMENT__PAWAPAY__BASE_URL`, `SAWABONA_PAYMENT__MOLLIE__BASE_URL`, `SAWABONA_PAYMENT__PADDLE__BASE_URL` | Another API base URL for that provider — a sandbox (`https://api-m.sandbox.paypal.com`, `https://sandbox-api.paddle.com`), a mock, a regional endpoint. Unset, the provider's production URL. |
| `SAWABONA_PAYMENT_HTTP__CONNECT_TIMEOUT_SECS` | Seconds to reach a provider. Default `5`. |
| `SAWABONA_PAYMENT_HTTP__REQUEST_TIMEOUT_SECS` | Seconds for a whole call to a provider. Default `20`. |
| `SAWABONA_PUBLIC_URL` | This engine's public address, used to build the webhook URL a vendor pastes into their provider. Required outside development: the server refuses to start without it. Development uses `http://localhost:<port>`. |
| `SAWABONA_PLATFORM_PRODUCT_SLUG` | Product an ISV's own subscription to the platform buys. Cancelling that subscription deactivates every product of their tenant; cancelling any other only ends the licence it paid for. Default `sawabona`. See [Payments](../payments.md). |
| `SAWABONA_RENEWAL_GRACE_DAYS` | Days a renewal may arrive late before the licence lapses. Default `3`. |
| `SAWABONA_OVER_CAP_GRACE_DAYS` | Days a licence may stay above its new device limit after a downgrade. Default `3`. |

## App stores

Each is empty until somebody sells through that store.

| Variable | Description |
|---|---|
| `SAWABONA_STORES__APP_STORE__ISSUER_ID`, `__KEY_ID`, `__PRIVATE_KEY`, `__BUNDLE_ID` | App Store Connect API credentials (`.p8` key in PEM) and the app's bundle id. |
| `SAWABONA_STORES__APP_STORE__TRUSTED_ROOTS` | Apple's root certificates, base64 DER, comma-separated. A chain proves nothing without a known root. |
| `SAWABONA_STORES__PLAY_STORE__SERVICE_ACCOUNT_JSON`, `__PACKAGE_NAME` | Google Play service account and package name. |
| `SAWABONA_STORES__PLAY_STORE__PUSH_AUDIENCE`, `__PUSH_SERVICE_ACCOUNT`, `__JWKS_JSON` | What a Pub/Sub push notification must carry to be accepted: its audience, its service account, and Google's key set. |
| `SAWABONA_STORES__APP_GALLERY__CLIENT_ID`, `__CLIENT_SECRET`, `__PUBLIC_KEY` | Huawei AppGallery credentials and the app's public key. |

## Caches and files

| Variable | Default | Description |
|---|---|---|
| `SAWABONA_CATALOG_CACHE_MAX_ENTRIES` | `1024` | Signed catalogue snapshots kept in memory. Read directly. |
| `SAWABONA_CATALOG_CACHE_MAX_BYTES` | `67108864` | Their total size. Read directly. |
| `SAWABONA_CATALOG_PATH` | `config/catalog.toml` | The catalogue file `sawabona db seed` and `db export-catalog` use. CLI only. |
| `ENVIRONMENT` | `development` | Which `config/<name>.toml` is loaded. Not the server's environment: that is `SAWABONA_SERVER__ENVIRONMENT`. |

## Retired

| Variable | What happens |
|---|---|
| `SAWABONA_WEBHOOKS__ALLOW_PRIVATE_DESTINATIONS` | Set `true` outside `development`, the server refuses to start. It did not relax the SSRF guard, it removed it. Name the destinations in `SAWABONA_WEBHOOK_PRIVATE_DESTINATIONS` instead. |
| `SAWABONA_WEBHOOK_TRUSTED_SUFFIXES` | Set, the server refuses to start and names the replacement. It exempted every host under a DNS suffix, on every port. |
| `SAWABONA_JWT__EXPIRATION_MINUTES`, `SAWABONA_SECURITY__ENABLE_SECURITY_MONITORING`, `SAWABONA_SECURITY__ENABLE_CERT_PINNING`, `SAWABONA_SECURITY__MAX_FAILED_ATTEMPTS`, `SAWABONA_SECURITY__LOCKOUT_DURATION_SECS` | Removed: nothing ever read them. Set, the server starts as before and logs a warning naming each one. A licence token lives 24 hours, capped at the licence's expiry. |

## Client SDKs

The SDKs are configured in code. They read three variables:

| Variable | Read by | Description |
|---|---|---|
| `SAWABONA_ENVIRONMENT` | every SDK | Tells a developer's machine from a real one. Anything but a local value (`development`, `dev`, `local`, `test`, `testing`, `ci`) refuses the `allow_insecure_http` opt-in. When it is unset, the Python, Java, C#, C and Rust SDKs read `ENVIRONMENT` instead, and TypeScript reads `NODE_ENV`. **The engine reads nothing from this name**, and refuses to start if it disagrees with `SAWABONA_SERVER__ENVIRONMENT`. |
| `SAWABONA_OFFLINE_USAGE_MAX_EVENTS` | Python, TypeScript, Go, Java, C#, C (and C++, Ada through C) | Most usage events kept while the engine is unreachable. |
| `SAWABONA_SDK_BACKEND` | Python | `python` forces the pure-Python client even when the Rust binding is installed. The proof itself is always computed by the native kernel. |

