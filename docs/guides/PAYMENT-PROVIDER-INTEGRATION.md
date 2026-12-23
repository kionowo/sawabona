# Payment Provider Integration Guide

This guide walks you through connecting a payment provider to Sawabona, so that
a payment issues a licence and a cancelled or reversed one stops it.

## Choosing a Payment Provider

Sawabona supports six providers, each a separate crate compiled in on demand:

| Provider | Feature / slug | Sells | Notes |
|---|---|---|---|
| **Stripe** | `stripe` | subscriptions, prepaid periods, usage | cards; the most complete integration |
| **Paddle** | `paddle` | subscriptions, prepaid periods, usage | merchant of record (handles VAT) |
| **PayPal** | `paypal` | subscriptions, prepaid periods | |
| **Flutterwave** | `flutterwave` | subscriptions, prepaid periods | African markets, cards and mobile money |
| **Mollie** | `mollie` | subscriptions, prepaid periods | Europe; plan changes land at the next renewal |
| **pawaPay** | `pawapay` | prepaid periods only | mobile money |

Only Stripe and Paddle can bill usage. What each provider can and cannot do is
in [Selling your product with Sawabona](ISV-ONBOARDING.md#what-works-with-which-payment-provider);
the running engine answers it too: `GET /api/v1/payment-capabilities`.

## Step 1: Build the engine with the provider

Providers are opt-in cargo features of `sawabona-api`. The default build has
Stripe only; the Docker image is built with all six.

```bash
cargo build --release -p sawabona-api --features paddle          # Stripe + Paddle
cargo build --release -p sawabona-api --features all-providers   # all six
```

Then list the ones to register at start-up (default `stripe`):

```bash
SAWABONA_PAYMENT_PROVIDERS=stripe,paddle
```

A name that is not compiled in is refused at start-up rather than skipped.

## Step 2: Create the provider account

### Stripe
1. In the [Stripe dashboard](https://dashboard.stripe.com), open Developers → API keys
2. Copy your **Secret key** (`sk_test_…` or `sk_live_…`)

### Paddle
1. Create a sandbox account at https://sandbox-login.paddle.com/signup
2. Generate an **API key** (Developer Tools → Authentication)

### Others
Each provider's dashboard has an API credentials section; the variable names
are below.

## Step 3: Give the engine the credentials

Either in the environment, read at start-up and stored encrypted in the
database:

```bash
# Encryption key for stored provider secrets (32 bytes, base64)
SAWABONA_ENCRYPTION_KEY=<openssl rand -base64 32>

SAWABONA_STRIPE_SECRET_KEY=sk_test_…
SAWABONA_STRIPE_WEBHOOK_SECRET=whsec_…
SAWABONA_PADDLE_API_KEY=…
SAWABONA_PADDLE_WEBHOOK_SECRET=pdl_ntfset_…
SAWABONA_PAYPAL_SECRET_KEY=<client_id>:<client_secret>
SAWABONA_PAYPAL_WEBHOOK_SECRET=<webhook id>   # PayPal verifies each delivery against it
SAWABONA_FLUTTERWAVE_SECRET_KEY=…
SAWABONA_FLUTTERWAVE_WEBHOOK_SECRET=…
SAWABONA_MOLLIE_API_KEY=…
SAWABONA_MOLLIE_NOTIFICATION_URL=https://<your-engine>/api/v1/webhooks/mollie
SAWABONA_PAWAPAY_API_TOKEN=…
```

Each can be given as a file instead (`SAWABONA_STRIPE_SECRET_KEY_FILE=…`), which
is how secrets should be passed.

Or at runtime, through the admin API, with an operator key:

```bash
curl -X PUT https://<your-engine>/api/v1/admin/payments/providers/paddle \
  -H "Authorization: ApiKey $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"api_key":"…","webhook_secret":"pdl_ntfset_…"}'
```

A vendor collecting on **their own** account stores it per tenant instead:
`PUT /api/v1/admin/payments/tenants/{tenant}/{provider}` — see
[Bring your own payment account](ISV-ONBOARDING.md#bring-your-own-payment-account-for-any-provider).

### Optional: override the provider API base URL

Each provider crate has the provider's production URL compiled in. Override it
per deployment for a sandbox host or a mock server:

```bash
SAWABONA_PAYMENT__STRIPE__BASE_URL=https://stripe-mock.example.com
SAWABONA_PAYMENT__PADDLE__BASE_URL=https://sandbox-api.paddle.com   # a pdl_sdbx_ key reaches it without this
SAWABONA_PAYMENT__PAYPAL__BASE_URL=https://api-m.sandbox.paypal.com  # required for sandbox credentials
SAWABONA_PAYMENT__FLUTTERWAVE__BASE_URL=…
SAWABONA_PAYMENT__MOLLIE__BASE_URL=…
SAWABONA_PAYMENT__PAWAPAY__BASE_URL=…
```

Unset or empty means the production URL.

## Step 4: Map each price to a plan

A payment issues a licence only for a price the engine knows. Map each of your
provider's prices to a plan of your product:

```bash
curl -X PUT https://<your-engine>/api/v1/admin/products/<product>/prices \
  -H "Authorization: ApiKey $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"provider":"stripe","plan":"pro","price_id":"price_1Abc…","billing_interval":"month"}'
```

`billing_interval` is `month` or `year`. A period paid once is
`"one_off": true` with `"duration_days": 90`. A provider that is told an amount
rather than given a price object also needs `amount_minor` and `currency`.
Routes that take a cadence from a customer (`/subscription/plan`) also accept
`monthly` / `annual`.

## Step 5: Configure webhooks

### Stripe
1. Developers → Webhooks → Add endpoint
2. URL: `https://<your-engine>/api/v1/webhooks/stripe`
3. Events: `checkout.session.completed`, `invoice.payment_succeeded`,
   `customer.subscription.updated`, `customer.subscription.deleted`,
   `charge.refunded`, `charge.dispute.created`
4. Copy the signing secret into `SAWABONA_STRIPE_WEBHOOK_SECRET`

A vendor on their own Stripe account does not do this by hand: storing the key
per tenant registers the endpoint on their account.

### Paddle
1. Developer Tools → Notifications → New destination
2. URL: `https://<your-engine>/api/v1/webhooks/paddle`
3. Select `transaction.completed`, `subscription.updated`,
   `subscription.canceled`, `adjustment.created` and `adjustment.updated`
4. Copy the destination secret (`pdl_ntfset_…`) into the provider's webhook secret

### Others
The same intake, `POST /api/v1/webhooks/{provider}`; a vendor's own account uses
`POST /api/v1/webhooks/{provider}/t/{tenant}`. Per-provider details are in
[Payments](../payments.md).

## Step 6: Test

Use the provider's test keys, then check that the engine reaches the provider:

```bash
curl -X POST http://localhost:8000/api/v1/admin/payments/providers/stripe/test \
  -H "Authorization: ApiKey <admin-key>"
```

```json
{"provider": "stripe", "healthy": true, "message": "…", "checked_at": "…"}
```

To receive webhooks on a development machine, expose it with a tunnel
(`stripe listen --forward-to localhost:8000/api/v1/webhooks/stripe` for Stripe,
or a tool such as ngrok) and point the provider at the tunnel's URL.

## Going to production

- Use live keys, passed as files or from your secrets manager, never committed.
- Point the provider's webhooks at the production domain.
- List the configured providers and test each one:

```bash
curl https://<your-engine>/api/v1/admin/payments/providers \
  -H "Authorization: ApiKey <admin-key>"
```

## Troubleshooting

| Issue | Solution |
|-------|----------|
| 401 on an admin call | Send `Authorization: ApiKey <key>`; `X-API-Key` and `Bearer` are not read |
| 403 on an admin call | The key is not an admin key, or is confined to a tenant or product |
| Provider not found | Compile it in (`--features`) and list it in `SAWABONA_PAYMENT_PROVIDERS`, then restart |
| Webhook not received | The URL must be publicly reachable and subscribed to the event at the provider |
| Signature verification fails | The engine holds a different webhook secret than the one the provider signs with |

## Next Steps

- [Payments](../payments.md) — the plugin design, which events create a licence
- [Deployment Guide](DEPLOYMENT-GUIDE.md) — production setup
