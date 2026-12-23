# Sawabona Paddle starter template

A working starting point for collecting with Paddle through `sawabona-core`.

## Quick start

1. **Copy the template**, from the root of the Sawabona repository. The
   command points the copy's dependencies at your checkout; the payment crates
   are not on a registry, so a plain `cp -r` elsewhere would not build
   (`cargo run -p sawabona-cli --` stands in for `sawabona`):
   ```bash
   sawabona init provider --provider paddle --output ../my-paddle-integration
   cd ../my-paddle-integration
   ```

2. **Configure:**
   ```bash
   cp .env.example .env
   # Fill in the key and the webhook secret from your Paddle dashboard
   ```

3. **Run:**
   ```bash
   cargo run --bin paddle-example
   ```

It prints whether you are in sandbox or live, what Paddle can collect, and
whether the credentials reach Paddle. It opens no checkout: that needs a Price
you own in your own account.

## The key decides sandbox or live

A key containing `_sdbx_` is sandbox, one containing `_live_` is live. Sandbox
is a separate host, so the URL is a second signal — but a URL can be overridden
by an environment variable and a key cannot, which is why the key is read first.

A `pdl_sdbx_` key reaches the sandbox host by itself. Set `PADDLE_BASE_URL`
only to reach another address, such as a mock or a proxy; the engine reads
`SAWABONA_PAYMENT__PADDLE__BASE_URL` for the same purpose.

## What Paddle can and cannot do

| | |
|---|---|
| Hosted checkout | yes |
| One-off purchase | yes |
| Customer billing portal | **yes** — you do not have to build one |
| Owns the prices | **yes** — the amount belongs in Paddle's Price object, not in a mapping row beside it |

Read these from `provider.capabilities()` rather than from this table: the
provider is what the engine asks, and a table in a README can drift.

## Where the secrets live

In the environment, never in a file in a repository. A webhook signing secret is
what makes an incoming event trustworthy — whoever holds it can send an event
the engine will accept as genuine.
