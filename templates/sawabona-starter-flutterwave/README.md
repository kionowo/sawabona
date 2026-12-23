# Sawabona Flutterwave starter template

A working starting point for collecting with Flutterwave through `sawabona-core`.

## Quick start

1. **Copy the template**, from the root of the Sawabona repository. The
   command points the copy's dependencies at your checkout; the payment crates
   are not on a registry, so a plain `cp -r` elsewhere would not build
   (`cargo run -p sawabona-cli --` stands in for `sawabona`):
   ```bash
   sawabona init provider --provider flutterwave --output ../my-flutterwave-integration
   cd ../my-flutterwave-integration
   ```

2. **Configure:**
   ```bash
   cp .env.example .env
   # Fill in your Flutterwave secret key and secret hash
   ```

3. **Run:**
   ```bash
   cargo run --bin flutterwave-example
   ```

## What running it does

With only `FLUTTERWAVE_API_KEY` set, it registers the provider, says whether the
key is a test or a live one, prints what Flutterwave can collect, and calls
Flutterwave once to prove the key works. Then it stops and says why.

If you also set `FLUTTERWAVE_CUSTOMER_EMAIL` and `FLUTTERWAVE_PLAN_ID`, it calls
the adapter's `create_subscription` with them and reads the result back. The
engine itself does not sell this way: it opens a hosted checkout, and the
customer pays there, by card or mobile money.

## Environment variables

| Variable | |
|---|---|
| `FLUTTERWAVE_API_KEY` | Required. Your secret key (Settings → API keys). A key containing `_TEST` is a test key; any other is live. |
| `FLUTTERWAVE_WEBHOOK_SECRET` | The **secret hash** you set on the webhook in the dashboard. Flutterwave signs nothing: it echoes this value in the `verif-hash` header, and the engine compares the two. The run does not use it; the engine does. |
| `FLUTTERWAVE_CUSTOMER_EMAIL`, `FLUTTERWAVE_PLAN_ID` | Optional, together: a customer's email address and the numeric id of a payment plan in your account. |
| `FLUTTERWAVE_BASE_URL` | Optional: another API address, such as a mock. Unset means Flutterwave's own. |

Flutterwave keeps a webhook URL for live and another for test, configured
separately: fill in both.

## What Flutterwave can and cannot do

| | |
|---|---|
| Hosted checkout | yes |
| One-off purchase | yes |
| Mobile money | yes |
| Customer billing portal | **no** |
| Owns the prices | **no** — the amount lives in the engine's price mapping |
| Plan change in place | **no** |

Read these from `provider.capabilities()` rather than from this table: the
provider is what the engine asks, and a table in a README can drift.

## What it is not

The template exercises the provider crate on its own. It is not a webhook
handler and does not issue licences: in a deployment the engine receives the
provider's webhooks itself, verifies them and issues the licence. Point the
provider at `https://<your-engine>/api/v1/webhooks/flutterwave` and give the engine
the credentials — see the
[payment provider integration guide](../../docs/guides/PAYMENT-PROVIDER-INTEGRATION.md).

## Files

```
sawabona-starter-flutterwave/
├── Cargo.toml     # dependencies, by path into the engine checkout
├── .env.example   # the variables above
├── LICENSE        # Apache-2.0: copy the code into your own project freely
├── README.md
└── src/
    └── main.rs
```
