# Sawabona PayPal starter template

A working starting point for collecting with PayPal through `sawabona-core`.

## Quick start

1. **Copy the template**, from the root of the Sawabona repository. The
   command points the copy's dependencies at your checkout; the payment crates
   are not on a registry, so a plain `cp -r` elsewhere would not build
   (`cargo run -p sawabona-cli --` stands in for `sawabona`):
   ```bash
   sawabona init provider --provider paypal --output ../my-paypal-integration
   cd ../my-paypal-integration
   ```

2. **Configure:**
   ```bash
   cp .env.example .env
   # Fill in your REST app's credentials and, for the sandbox, PAYPAL_BASE_URL
   ```

3. **Run:**
   ```bash
   cargo run --bin paypal-example
   ```

## What running it does

It registers the provider, says whether it is talking to the sandbox or to
live, prints what PayPal can collect, and calls PayPal once to prove the
credentials work. Then it stops.

It creates no subscription, and cannot: a PayPal subscription starts only when
its buyer approves it on PayPal's own page, so the adapter refuses
`create_subscription` and the engine sells through a hosted checkout instead.

## Environment variables

| Variable | |
|---|---|
| `PAYPAL_API_KEY` | Required. Your REST app's credentials as **one** value, `client_id:client_secret` (Apps & Credentials in the [developer dashboard](https://developer.paypal.com/dashboard/)). |
| `PAYPAL_WEBHOOK_SECRET` | The id of the webhook you added to the app (`WH-…`). PayPal issues no signing secret: it verifies each notification against the id of the webhook that sent it. The run does not use it; the engine does. |
| `PAYPAL_BASE_URL` | `https://api-m.sandbox.paypal.com` for sandbox credentials. Unset means live. |

## The address decides sandbox or live

PayPal's credentials carry no test marker, so the API address is the only
signal: the sandbox host is sandbox, anything else is live. Sandbox credentials
without `PAYPAL_BASE_URL` are reported as live and then refused by the live
API. The engine reads `SAWABONA_PAYMENT__PAYPAL__BASE_URL` for the same purpose.

## What PayPal can and cannot do

| | |
|---|---|
| Hosted checkout | yes — a subscription the buyer approves, or a one-off order |
| One-off purchase | yes |
| Customer billing portal | **no** — a buyer manages a PayPal subscription from inside their own PayPal account |
| Owns the prices | yes — a billing plan at PayPal carries the amount |
| Plan change in place | **no** |

Read these from `provider.capabilities()` rather than from this table: the
provider is what the engine asks, and a table in a README can drift.

## What it is not

The template exercises the provider crate on its own. It is not a webhook
handler and does not issue licences: in a deployment the engine receives the
provider's webhooks itself, verifies them and issues the licence. Point the
provider at `https://<your-engine>/api/v1/webhooks/paypal` and give the engine
the credentials — see the
[payment provider integration guide](../../docs/guides/PAYMENT-PROVIDER-INTEGRATION.md).

## Files

```
sawabona-starter-paypal/
├── Cargo.toml     # dependencies, by path into the engine checkout
├── .env.example   # the variables above
├── LICENSE        # Apache-2.0: copy the code into your own project freely
├── README.md
└── src/
    └── main.rs
```
