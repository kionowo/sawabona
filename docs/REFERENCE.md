# Reference

Everything you need to run Sawabona, sell against it, and integrate a client.
For the five-minute path, read [Getting started](GETTING-STARTED.md) first.

## Why Sawabona?

You sell software and you want three things: the money in **your** account, the
licence to stop when the payment stops, and a check that cannot be faked by
replaying a recorded answer.

A licence check here is not a yes/no over the wire. The client and the server
each derive a figure from a shared secret and prove they drew the same one. An
observer learns neither the figure nor which of three families it came from, and
a captured response is worth nothing on the next challenge because the challenge
is new each time.

Sawabona does not hold your money. The customer pays into your own payment
account and the engine reacts to your provider's webhook.

## Install and run

The server and the CLI are not published on crates.io. Build and run them from
source:

```bash
cp .env.example .env                    # set SAWABONA_DATABASE__URL
cargo run -p sawabona-cli -- db migrate # create the schema (the CLI binary is `sawabona`)
cargo run -p sawabona-api               # serves on 127.0.0.1:8000
```

`cargo install --path sawabona-cli` puts `sawabona` on your `PATH`. There is
no release yet; from the first tagged version on, releases also publish prebuilt
CLI archives and the server image `ghcr.io/kionowo/sawabona/sawabona-api`.

**Prerequisites.** Rust 1.100 (pinned in `rust-toolchain.toml`), PostgreSQL 15 or 16, the versions CI runs (the migrations need 13 or later). Redis is needed only to run
several copies of the engine (`SAWABONA_REDIS__URL`), which then share their
rate limit and pending challenges; a single copy needs none.

Health and configuration, before anything else:

```bash
sawabona config validate            # refuses to start on a bad one, and says why
sawabona health check
```

## Walkthrough

Product, plan, licence, validation. Management calls need an **admin** key, sent
as `Authorization: ApiKey <key>` — `X-API-Key` is not read, and neither is a
`Bearer` token, which is only the licence token `/api/v1/licenses/validate` returns.

```bash
export ADMIN_KEY=test-operator-key   # config/development.toml ships this fixture
```

### 1. A product

```bash
curl -sX POST localhost:8000/api/v1/products \
  -H "Authorization: ApiKey $ADMIN_KEY" -H 'Content-Type: application/json' \
  -d '{"name":"My App","slug":"myapp","version":"1.0.0"}'
```

`slug` becomes the product segment of every licence key it mints, so it is
limited to **1–8 characters, lowercase letters, digits and inner hyphens, with
no underscore** — a key is six underscore-separated segments and an underscore
here would add a seventh. For a longer name, keep the readable slug and add a
short `key_slug`:

```json
{"name": "My Application", "slug": "my-application", "key_slug": "myapp"}
```

### 2. A plan

```bash
curl -sX POST localhost:8000/api/v1/plans \
  -H "Authorization: ApiKey $ADMIN_KEY" -H 'Content-Type: application/json' \
  -d '{"name":"Pro","product_id":"'"$PRODUCT_ID"'","slug":"pro","tier":"tier2","price_monthly":4900}'
```

Prices are in **minor units** — 4900 is 49.00. A plan carries what the licences
under it are allowed to do:

| field | meaning |
|---|---|
| `features` | feature flags the client can read off a validated entitlement |
| `max_devices` | machines **one seat** may activate |
| `max_api_calls` | monthly call quota, `null` for none |
| `price_monthly` · `price_annual` | minor units; `null` means contract-priced |
| `lease_ttl_secs` | floating seats: a device that stops heartbeating is released |

`tier` is the commercial **level** (`tier0`…`tier3`); `slug` is the plan. Two
products' plans at the same rank share a tier, so the tier alone never
identifies a plan.

### 3. A licence

```bash
curl -sX POST localhost:8000/api/v1/licenses \
  -H "Authorization: ApiKey $ADMIN_KEY" -H 'Content-Type: application/json' \
  -d '{"product_id":"'"$PRODUCT_ID"'","plan_id":"'"$PLAN_ID"'","max_activations":5,"duration_days":365}'
```

The server generates the key — you do not supply one. **The plaintext is
returned exactly once**; only its hash is stored. Copy it then.

```
saw_default-tenant_myapp_live_a1b2c3d4e5f6a7b8c9d0_f0e1
 │        │          │     │            │           └ checksum
 │        │          │     │            └ random
 │        │          │     └ environment: live | test
 │        │          └ the product's key_slug
 │        └ tenant
 └ prefix
```

Six underscore-separated segments, read by position. That is why no segment may
contain an underscore.

### 4. Validation

Two steps, and every SDK does both for you: fetch a challenge, then submit the
proof with the key.

```bash
CHALLENGE=$(curl -sX POST localhost:8000/api/v1/geometric-proof/challenge \
  -H 'Content-Type: application/json' \
  -d '{"license_key":"'"$KEY"'","product_slug":"myapp","device_hash":"'"$DEVICE"'"}')

curl -sX POST localhost:8000/api/v1/licenses/validate \
  -H 'Content-Type: application/json' \
  -d '{"license_key":"'"$KEY"'","device_fingerprint":"'"$DEVICE"'",
       "proof":{"challenge_id":"…","proof":"…"}}'
```

Both are unauthenticated by design: the licence key **is** the credential, and
solving the challenge is the proof of holding it.

The challenge does not name the figure family. It is derived from the bootstrap
secret on both sides, so nothing on the wire announces which of the three it is.

## Selling

### Choosing a provider

Sawabona supports four direct payment providers: Stripe, Paddle, Mollie and pawaPay. The former direct PayPal and Flutterwave adapters have been removed. Historical database records and schema migrations are retained; they are not active integrations. PayPal as a payment method through an eligible retained provider is separate. Pick by region, and by what you sell.

**They are not interchangeable, and one difference decides a business model.**
Only Stripe and Paddle declare `meters_usage`: everywhere else a subscription is
a fixed amount settled when it is created, with no usage API to add to it. A
plan priced on consumption — per call, per seat past an allowance, per gigabyte
— cannot be charged through the others. You can still meter it, and you will
never bill it.

Ask the engine rather than this page, which is a snapshot:

```bash
curl -s https://<your-engine>/api/v1/payment-capabilities
```

The rest of the engine's job is the same either way.

```bash
sawabona init provider --provider stripe   # writes a starter project (run from the repository root)
```

Configure it by environment variable **before** starting the server — the
provider is seeded from the environment at boot:

```bash
export SAWABONA_STRIPE_SECRET_KEY=sk_test_…
export SAWABONA_STRIPE_WEBHOOK_SECRET=whsec_…
```

A provider must be compiled in (`--features`, or `all-providers`, which the
Docker image uses) and listed in `SAWABONA_PAYMENT_PROVIDERS` (default `stripe`).
Its credentials can be enabled or rotated at runtime through
`PUT /api/v1/admin/payments/providers/{provider}`.

### Seats and activations

Two numbers, and neither is Sawabona's to choose:

```
activations = seats bought  ×  plan.max_devices
```

`seats` comes from the purchase — the quantity on the subscription line, or
`metadata.seats` on a checkout session, which carries no line items.
`max_devices` comes from the plan: a person has a workstation and a CI runner,
so one seat is rarely one machine.

See [Selling your product with Sawabona](guides/ISV-ONBOARDING.md) for the
full path, including collecting into your own account.

## CLI reference

```
sawabona <command> [subcommand] [options]
```

| command | subcommands |
|---|---|
| `db` | `init` · `migrate` · `schema-contract` · `reset` · `seed` · `status` · `export-catalog` · `backup` · `restore` |
| `license` | `create` · `list` · `validate` · `revoke` · `rotate-key` · `transfer` |
| `product` | `create` · `list` · `update` · `delete` · `reassign` · `packages` |
| `plan` | `create` · `list` · `update` · `delete` |
| `server` | `start` · `stop` · `status` |
| `config` | `validate` · `show` |
| `health` | `check` |
| `init` | `provider` |
| `key` | `hash` |
| `interactive` | `run` |
| `version` | — |

Every command takes `--help`. Full options: [CLI reference](reference/CLI-REFERENCE.md).

## API

### Authentication

| surface | credential |
|---|---|
| management (products, plans, licences, admin) | `Authorization: ApiKey <admin key>` |
| validation, challenge, heartbeat, seat release | the licence key itself — no header |
| catalogue, public key | none; they are public on purpose |

There is no open mode. A missing `Authorization` header on a management route
is a 401 whatever is configured.

Being in `SAWABONA_API_KEYS__KEYS` gets a caller past the door; management
routes then also require `SAWABONA_API_KEYS__ADMIN_KEYS` (or
`SAWABONA_ADMIN_API_KEY`, which is added to both).

Platform payment-provider configuration, catalogue read tokens, unresolved
validation attempts and unresolved/unattributed payment diagnostics require an
**engine operator**: an admin key with no tenant or product restriction.
`X-Act-As-Tenant` narrows an operator request too, so such a request cannot
administer those platform resources. Tenant administrators retain access to
their own tenant resources.

Management keys operate in one environment: keys listed in
`api_keys.test_keys` use `test`; other management keys use `live`. Licence
listings, direct-ID reads and mutations, issuer operations, and associated
device management respect that boundary. A cross-environment request is refused
with HTTP 403 before mutation. Public licence-key and licence-JWT operations
remain bound to their own licence credential.

### Platform resources and store intake

Store-product mappings are platform resources and require the same unconfined
operator key as provider configuration. Failed authentication is subject to
the per-IP rate limit before JWT or TOTP processing.

Authenticated Google Play push intake also requires
`SAWABONA_STORES__PLAY_STORE__PUSH_SERVICE_ACCOUNT`. The signed token must carry
that exact `email` and `email_verified=true`, alongside the configured audience.
Apple JWS certificate chains are validated with rustls-webpki, with issuer
constraints and the App Store leaf/intermediate signing-policy extensions.

### Metered usage and recovery

`POST /api/v1/subscription/usage` and `POST /api/v1/subscription/usage/settle`
accept `subscription_ref` and `product`. A tenant with more than one matching
subscription/product must supply them; the engine never chooses the most recent
subscription implicitly. The selected subscription is checked against the API
key's tenant, products and environment before usage is read or changed.
Credentials come from its recorded collecting account, without owner fallback.
A disabled collecting account cannot raise new usage charges.

`POST /api/v1/billing-portal` and `POST /api/v1/subscription/plan` follow the
same rules: the newest subscription inside the key's tenant, products and
environment (licence or keyless purchase), on its recorded collecting account
with no owner fallback (503 if it is unavailable, 409 `account_unreconciled` for
a legacy record). The plan change accepts `monthly`, `annual`, `month`, `year`
or `yearly`; see
[API Reference](reference/API-REFERENCE.md#managing-a-subscription-that-already-exists).

Period counters distinguish tenant, provider, subscription, collecting account,
environment, product and meter. Concurrent cumulative reports reserve disjoint
ranges in PostgreSQL. Each outbound report/settlement is saved with an immutable
payload and identifier before dispatch. `operation_pending` distinguishes
durable acceptance from provider delivery; `delivered_total` states the latter.
Committed pending work is recovered by the API's background worker.

Stripe retries reuse the original operation and are bounded by the provider's
idempotency window. Paddle does not expose such an idempotency key: an uncertain
charge is quarantined, never inferred from a similar recent charge and never
automatically charged again. An unconfined operator in the matching environment
can record authoritative provider reconciliation through
`POST /api/v1/admin/usage-operations/{id}/resolve` with
`{"applied": true, "evidence_ref": "provider transaction or support reference"}`.
With `applied=false`, the operator confirms that dispatch did not apply and
permits retry of the same immutable operation. In-flight operations cannot be
overridden.

Legacy period counters are preserved. Their old tenant/provider/meter identity
cannot establish which subscription, account or environment paid: those rows
require verified reconciliation before they can be billed under a new identity.

### Store lifecycle and durable announcements

Disabling auto-renewal keeps access active until the authoritative paid expiry.
Refunds immediately remove the reversed transaction's paid period. Other
unrefunded purchases remain valid: the right's expiry is recomputed as the latest
expiry among those transactions, not retained from its previous aggregate.
Authenticated transaction identities, purchase times, exact paid expiries and
reversal tombstones are stored in `store_paid_transactions`, under the existing
per-subscription transaction lock. A shorter newer paid renewal is retained even
while an older annual period still contributes to the right. Refund-before-receipt,
receipt-before-refund and replay converge to the same paid-period result.
The same refunded transaction cannot be restored by replaying its receipt.
Each transaction also retains its authenticated store SKU and approved product
and plan association. The effective product, plan, SKU and expiry come from one
eligible unrefunded transaction whose expiry is still in the future, ordered by
latest expiry, purchase time and transaction identity. An expired Premium receipt
cannot lend its plan to Basic's paid period. A Premium refund recomputes the plan
as well as the expiry. New renewal identities require an authenticated SKU;
known identities retain their stored association instead of borrowing the
aggregate right's current plan.

This reconciliation needs the schema `sawabona db migrate` creates.
Previously discarded receipts cannot be reconstructed from an aggregate expiry;
historical repair requires explicit reconciliation from authoritative provider
records, not an assumption that previously handled events will be reapplied.
No transaction periods are guessed or backfilled from aggregate rights. Legacy
adapters without transaction identity retain the conservative
terminal-state guards, not the transaction-level reconciliation guarantee.

The migration initializes pre-existing subscriptions as `history_reconciled=false`
and old ledger rows as `paid_verified=false`. An empty ledger is not evidence that
a historical receipt was never refunded. Historical terminal decisions and a
persistent `history_cutoff_at` remain binding until fresh provider evidence
establishes a current paid transaction. Integrations built on `sawabona-core` use
`reconcile_verified_purchase`, with a provider-verified current paid-state lookup
(`StoreEvidence.current_state_verified`), not merely a valid historical JWS.
That evidence is not deserialized from client requests. The update, paid period,
right and announcement commit together; unknown older periods stay ineligible.
The historical cutoff remains after reconciliation, so presenting another unseen
old receipt cannot silently make it paid. This is a core integration entry point,
not an unauthenticated HTTP or manual boolean-toggle API.

Purchases, incoming-event success and outgoing announcement obligations commit
together. Store grants/revocations and licence lifecycle writes use the same
transactional enqueue API. An obligation remains durable even when no subscriber
is configured; the dispatcher expands it after subscriber setup or restart.

### Refusals

Every refusal carries a `reason` beside its sentence:

```json
{"error": "bad_request", "message": "This licence expired on 3 March 2027. Renew it to continue.",
 "status": 400, "reason": "license_expired"}
```

Four of the five licence refusals answer **HTTP 400**, so the status alone does
not say which one it is. Branch on `reason`, display `message`, and treat an
absent `reason` as absent rather than unknown. The full list, and what each one
asks the holder to do: [Refusal codes](reference/REFUSAL-CODES.md).

### Everything else

[API reference](reference/API-REFERENCE.md) has every endpoint. The
machine-readable surface is the OpenAPI document the running engine serves at
`/api-docs/openapi.json` (to an engine-operator key unless
`SAWABONA_SERVER__PUBLIC_API_DOCS=true`); a test in the engine fails when a served route is
missing from it, in either direction.

## Client integration

Nine SDKs — Python, Rust, TypeScript, Go, Java, C#, C, C++, Ada — all binding
the same `sawabona-proof` kernel, so a proof computed in any of them is
byte-identical. The native ones go through a shared C ABI; Python uses PyO3 and
TypeScript WebAssembly.

```rust
let mut client = LicenseClient::builder("https://licence.example.com", key, "myapp")
    .trusted_key(KID, PUBLIC_KEY_B64) // your engine's key, from GET /api/v1/catalog/public-key
    .try_build()?;

let result = client.validate().await?;
if result.features.iter().any(|f| f == "advanced-export") { … }
```

```python
from sawabona_sdk import LicenseClient

client = LicenseClient(
    "https://licence.example.com", key, "myapp",
    trusted_keys={KID: PUBLIC_KEY_B64},  # your engine's key, pinned at build time
)
result = client.validate()
```

A self-hosted engine's key is pinned as above; a client pointed at another host
with no key pinned refuses to start. The hosted engine's keys are built into
every SDK, so a client pointed at it needs no pin.

Pick the SDK and read its own README: [Client SDKs](SDKS.md). To embed the
engine itself rather than talk to one, see
[Using sawabona-core as a library](guides/LIBRARY-USAGE.md).

### Offline

A validated entitlement is cached and signed. With a trust anchor pinned, a
client re-verifies the cached envelope's Ed25519 signature on load, so a forged
cache is refused — and the cache is served **only** when the server is
unreachable. An authoritative denial (400/401/403/404) is never retried and
never falls back.

The key to pin is the **product owner's**. A vendor who registered a signing
key has every validation of their products signed with it, including licences
their customers bought; otherwise the engine's key signs. A client clock up to
five minutes behind the engine still accepts a fresh entitlement: `nbf` is
`iat` minus 300 seconds.

For a machine that never reaches the engine, `POST
/api/v1/licenses/{id}/offline-token` mints a signed token in advance. It is
refused for a licence that `/validate` would refuse, and it never outlives the
licence. Where the licence's plan allows it, the holder fetches the same token
with the key alone, `POST /api/v1/licenses/self/offline-token`, so a machine
that can reach the engine renews its own. Details in the
[API reference](reference/API-REFERENCE.md#offline-token).

## Security practices

- **Pin a trust anchor.** A cache-capable client in production without one has
  no cryptographic check on an offline entitlement; the SDKs refuse to build in
  that shape unless you opt out explicitly.
- **Verify webhook signatures.** The engine does; if you proxy them, do not
  strip the signature header or rewrite the body — the signature covers the
  exact bytes.
- **One key, one privilege.** An admin key can create and revoke licences. Do
  not reuse it as the read key for a storefront.
- **Rotate provider secrets through the admin API**, not by editing rows.
- Full checklist before taking real money:
  [Production security checklist](security/PRODUCTION-SECURITY-CHECKLIST.md).

## Troubleshooting

**The server will not start.** `sawabona config validate` first — it refuses a
placeholder secret, a short JWT secret, and a startup migration outside
development, and each refusal names the variable.

**Database connection refused.** Check `SAWABONA_DATABASE__URL` and that
PostgreSQL accepts the credentials: `psql "$SAWABONA_DATABASE__URL" -c 'select 1'`.

**Validation fails.** Read `reason`, not the status. `license_not_found` is a
typo or the wrong environment — a `test` key never validates against a `live`
deployment. `license_pending_activation` means a replacement key was minted and
not acknowledged, which is one call.

**Activation limit reached.** `activations = seats × max_devices`. Release a
seat rather than raising the cap: `POST /api/v1/devices/{id}/deactivate`, or the
self-service `POST /api/v1/licenses/self/devices/release`.

**A provider is not found.** It is opted in at build time and seeded from the
environment at boot. Set its variables, then restart — a running server does not
pick them up.

**Webhooks are not arriving.** Confirm the subscription at the provider before
reading the code: an event nobody subscribed to is never sent. The engine's
endpoint is `POST /api/v1/webhooks/{provider}`, and per-ISV
`POST /api/v1/webhooks/{provider}/t/{tenant}`.

## Turning licence events into evidence

The engine emits a signed event whenever an entitlement changes:
`license.created`, `license.revoked`, `license.suspended`, `license.expired`,
`license.renewed`, `license.rotated`, `license.transferred`, `license.plan_changed`,
`device.released`, `invoice.paid`, `right.created` and `right.ended`. Each
delivery carries `Sawabona-Signature: t=<unix>,v1=<hex>`, an HMAC-SHA256 over
`"{t}.{body}"` with the endpoint's secret. An endpoint registered with no
`event_types` receives every one of them, new ones included; one that names a
list receives only those.

**How a subscription's end is announced.** Never when the customer asks to
cancel — they keep the period they paid for, to the day — but when it ends:

| Event | When | Produced by | Announced once because |
|---|---|---|---|
| `license.suspended` | The provider's terminal event (Stripe `customer.subscription.deleted`, Paddle `subscription.canceled`, Mollie equivalents) suspends the licence at period end. | The webhook handler, in the transaction that suspends the licence. | The obligation key is `license.suspended:<id>:<updated_at of the suspended row>`; a provider replay does not move the row. |
| `license.expired` | A subscription licence is still `active` (or `pending_activation`) and its `expires_at` has passed with no renewal — how a Mollie subscription ends, and the backstop for a terminal event that never arrived. The licence's status is not changed. | A sweep every `SAWABONA_WEBHOOKS__LICENSE_EXPIRY_INTERVAL_SECS` (600 s by default). | The obligation key is `license.expired:<id>:<expires_at, unix seconds>`. A renewal moves `expires_at`, so nothing is due before the new date — and that later expiry is announced too. |

Both carry the same payload as `license.revoked` (licence, tenant, product,
plan, `expires_at`, `key_hash`…) plus `reason` (`"subscription_ended"` or
`"expired"`) and `superseded_by`: the id of another licence of the same holder
for the same product that still stands, or `null`. A gateway lowers the plan on
either event unless `superseded_by` names a licence — the customer took out a
new subscription before the old one ran out and is still paying.

**How a renewal is announced.** Every paid renewal of a subscription licence:

| Event | When | Produced by | Announced once because |
|---|---|---|---|
| `license.renewed` | A renewal payment put the licence on its new term — on time, or late (dunning: the card was retried and paid after the licence had expired). Not for a licence the payment leaves out of force: a revoked one, or a suspended one, which a renewal does not lift — except the payment PayPal confirms (`PAYMENT.SALE.COMPLETED`) for a subscription it had suspended after failed payments, which lifts the billing suspension and is announced with `reactivated: true` (see `POST /api/v1/subscription/reactivate`). | The renewal handler, in the transaction that extends the licence, once the plan and seats the invoice states have landed. | The obligation key is `license.renewed:<id>:<new expires_at, unix seconds>`; a provider retry of the same payment does not move the date. |

The payload is `license.created`'s — licence, tenant, product, `plan_slug`,
`plan_tier`, the new `expires_at`, `billing_interval` — plus `reactivated`:
`true` when the licence had lapsed before this payment (its previous
`expires_at` had passed, or it was suspended). A gateway raises the plan on it
exactly as on `license.created`; announcing every renewal, not only a comeback,
lets it repair any drift, and applying a plan is idempotent.

**Deliveries are not ordered.** Each delivery is retried on its own
exponential backoff, and up to four go to one host at once, so an ending whose
first delivery failed can arrive AFTER the `license.renewed` that followed it.
A consumer must not let it lower the plan: compare the events' `created_at`
(the moment the engine announced each, in the order the licence's row lock put
them) and ignore an ending older than the last renewal applied for the same
`license_id`.

A vendor who also keeps an append-only evidence log can subscribe an endpoint
and write those events into it as they happen, so that "was this software
allowed to run on 12 March?" is answered by a signed entry rather than by
today's administration screen. Nothing in the engine needs such a log.

Two things it is worth knowing before building one. The entry records what THIS
ENGINE said and when — it does not observe the vendor's software, so a sealed
revocation is not evidence that anything stopped running. And a delivery that
never arrived leaves no trace in the log; a gap is found by comparing the event
ids this engine assigns, which is why they are stable across every endpoint
that receives the same event.

## Questions

**Can I self-host?** Yes — the licence is written for it. See
[Deployment](guides/DEPLOYMENT-GUIDE.md).

**Can I use several payment providers at once?** Yes. Each is independent, and a
licence records which one paid for it.

**How do I back up licences?** `sawabona db backup`. The keys are stored hashed,
so a backup cannot leak them.

**Is there a rate limit?** Two. Requests are limited per client IP
(`SAWABONA_RATE_LIMIT__*`, 100 per second by default); a refused request answers
429 `rate_limited`. Separately, a plan's `max_api_calls` caps the usage a licence
may record per billing period: over it, `POST /api/v1/licenses/usage` answers 429
`quota_exhausted` with `resets_at`.

**How do I rotate a licence key?** `sawabona license rotate-key`. The old key
stops validating and the new one is returned once; the holder acknowledges it,
which is what `license_pending_activation` is waiting for.

**What happens when a payment reverses?** The engine revokes. The refusal says
`license_revoked` and deliberately does not say why: on a vendor's licence the
holder may be the vendor's own end user, and a payment dispute is not theirs.

## Where to next

- [Selling your product with Sawabona](guides/ISV-ONBOARDING.md)
- [License service guide](guides/LICENSE-SERVICE-GUIDE.md) — revoke, rotate,
  transfer, heartbeats, offline tokens
- [Geometric Proof specification](security/GEOMETRIC-PROOF.md) — enough to write
  an independent implementation
