# Sawabona Mollie starter template

A working starting point for collecting with Mollie through `sawabona-core`.

## Quick start

1. **Copy the template**, from the root of the Sawabona repository. The
   command points the copy's dependencies at your checkout; the payment crates
   are not on a registry, so a plain `cp -r` elsewhere would not build
   (`cargo run -p sawabona-cli --` stands in for `sawabona`):
   ```bash
   sawabona init provider --provider mollie --output ../my-mollie-integration
   cd ../my-mollie-integration
   ```

2. **Configure:**
   ```bash
   cp .env.example .env
   # Fill in the API key from your Mollie dashboard. Mollie signs no webhook,
   # so MOLLIE_WEBHOOK_SECRET can stay unset.
   ```

3. **Run:**
   ```bash
   cargo run --bin mollie-example
   ```

It prints whether you are in test or live, what Mollie can collect, and whether
the credentials reach Mollie. It opens no checkout: that needs a price you own,
and a template that invents one fails for a reason that has nothing to teach.

## The key decides test or live

Mollie serves test and live from the **same base URL**, so the key prefix is the
only signal there is: `test_` is test, `live_` is live. Anything else and the
engine says it cannot tell rather than guessing — guessing wrong stamps a test
payment as a live licence.

## What Mollie can and cannot do

| | |
|---|---|
| Hosted checkout | yes |
| One-off purchase | yes |
| Customer billing portal | **no** — your gateway offers its own place for a customer to manage a subscription |
| Owns the prices | **no** — the amount lives in the mapping row on your side, not in a Mollie object |

Read these from `provider.capabilities()` rather than from this table: the
provider is what the engine asks, and a table in a README can drift.

## Where the secrets live

In the environment, never in a file in a repository. Mollie has no webhook
signing secret: its webhook carries only a payment id, and the engine reads
the payment back from Mollie with your API key before believing anything. The
API key is therefore the one secret here.
