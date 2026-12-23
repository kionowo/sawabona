# Sawabona Stripe starter template

A working starting point for collecting with Stripe through `sawabona-core`.

## Quick start

1. **Copy the template**, from the root of the Sawabona repository. The
   command points the copy's dependencies at your checkout; the payment crates
   are not on a registry, so a plain `cp -r` elsewhere would not build
   (`cargo run -p sawabona-cli --` stands in for `sawabona`):
   ```bash
   sawabona init provider --provider stripe --output ../my-stripe-integration
   cd ../my-stripe-integration
   ```

2. **Configure:**
   ```bash
   cp .env.example .env
   # Fill in your Stripe secret key
   ```

3. **Run:**
   ```bash
   cargo run --bin stripe-example
   ```

## What running it does

With only `STRIPE_API_KEY` set, it registers the provider, says whether the key
is a test or a live one, prints what Stripe can collect, and calls Stripe once
to prove the key works. Then it stops and says why.

It goes further only if you also set `STRIPE_CUSTOMER_ID` and `STRIPE_PRICE_ID`.
Both must name things that exist in **your** Stripe account: with them, the
template creates a real subscription for that customer and reads it back.

## Environment variables

| Variable | |
|---|---|
| `STRIPE_API_KEY` | Required. Your secret key, `sk_test_…` or `sk_live_…` (Developers → API keys). The prefix decides test or live. |
| `STRIPE_WEBHOOK_SECRET` | Optional here: the endpoint's signing secret, `whsec_…`. The run does not use it; the engine does. |
| `STRIPE_CUSTOMER_ID`, `STRIPE_PRICE_ID` | Optional, together: `cus_…` and `price_…` from your own account. |
| `STRIPE_BASE_URL` | Optional: another API address, such as a mock. Unset means Stripe's own. |

## What Stripe can and cannot do

| | |
|---|---|
| Hosted checkout | yes |
| One-off purchase | yes |
| Customer billing portal | yes |
| Owns the prices | yes — the amount lives on Stripe's Price object |
| Plan change in place | yes |

Read these from `provider.capabilities()` rather than from this table: the
provider is what the engine asks, and a table in a README can drift.

## What it is not

The template exercises the provider crate on its own. It is not a webhook
handler and does not issue licences: in a deployment the engine receives the
provider's webhooks itself, verifies them and issues the licence. Point the
provider at `https://<your-engine>/api/v1/webhooks/stripe` and give the engine
the credentials — see the
[payment provider integration guide](../../docs/guides/PAYMENT-PROVIDER-INTEGRATION.md).

## Files

```
sawabona-starter-stripe/
├── Cargo.toml     # dependencies, by path into the engine checkout
├── .env.example   # the variables above
├── LICENSE        # Apache-2.0: copy the code into your own project freely
├── README.md
└── src/
    └── main.rs
```
