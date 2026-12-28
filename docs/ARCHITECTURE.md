# Architecture

How the Sawabona engine is put together: the crates in this repository, how a
client reaches the engine, and where the client SDKs live.

## Crates

This repository is one Cargo workspace. The engine is source-available under
BUSL-1.1; the proof kernel is Apache-2.0 so that every client can embed it.

| Crate | Role | Licence |
|---|---|---|
| `sawabona-proof` | The geometric-proof kernel: crypto primitives, geometry, target sets and the challenge-response protocol. No database, no server. | Apache-2.0 |
| `sawabona-proof-ffi` | A stable C ABI over the kernel, so the native SDKs bind the same implementation. | Apache-2.0 |
| `sawabona-core` | The engine's library: domain model, licence keys, PostgreSQL repositories, the payment-provider abstraction, webhooks and the challenge engine. | BUSL-1.1 |
| `sawabona-api` | The REST server (Actix Web), binary `sawabona-api`. | BUSL-1.1 |
| `sawabona-cli` | The command-line tool, binary `sawabona` ([CLI Reference](reference/CLI-REFERENCE.md)). | BUSL-1.1 |
| `sawabona-payments/payment-*` | One crate per payment provider: Stripe, Paddle, Mollie, pawaPay; legacy adapters: PayPal, Flutterwave. | BUSL-1.1 |

Build everything with `cargo build --workspace`.

## How a request flows

```
┌──────────────────────────────────────────────────────────────┐
│ Your application, with a Sawabona SDK                        │
└──────────────┬───────────────────────────────────────────────┘
               │ HTTPS: geometric-proof challenge, then /validate
               ▼
┌──────────────────────────────────────────────────────────────┐
│ sawabona-api                                                 │
│  /api/v1/geometric-proof/challenge  /api/v1/licenses/validate│
│  /api/v1/licenses, /products, /plans (management, API key)   │
│  /api/v1/webhooks/{provider}         (provider signature)    │
└──────┬───────────────────────────────┬───────────────────────┘
       │                               │
       ▼                               ▼
┌──────────────┐  optional  ┌───────┐  ┌──────────────────────┐
│  PostgreSQL  │            │ Redis │  │ Payment providers    │
│  (licences,  │            │       │  │ (Stripe, Paddle, …)  │
│   products,  │            └───────┘  └──────────────────────┘
│   devices)   │
└──────────────┘
```

PostgreSQL is required. Redis is optional: several copies of the engine share
their rate limit and pending challenges through it
([Environment Variables](reference/ENV-VARS-REFERENCE.md#several-copies-of-the-engine)).
Your own back office or gateway talks to the same REST API with an API key; the
[API Reference](reference/API-REFERENCE.md) lists every route.

## Client SDKs

The SDKs are not in this repository: each lives in its own `kionowo/sawabona-sdk-*`
repository (Rust, Python, TypeScript, Go, Java, .NET, C, C++, Ada); the install
commands are in [SDKS.md](SDKS.md). Every one uses the same `sawabona-proof`
kernel, so a proof computed in any language is byte-identical. See
[SDKs](SDKS.md) to choose one and build it.

## Payment providers

The provider crates live under `sawabona-payments/` and are workspace members.
Each is wired into `sawabona-api` behind a cargo feature
(`--features stripe,paddle,…`, or `--features all-providers`); the default
build includes Stripe only, so a build carries only the providers it runs. At
run time, `SAWABONA_PAYMENT_PROVIDERS` chooses which of the compiled providers
are registered.

A provider is shipped only when an incoming webhook can be authenticated with a
documented scheme: a signature or shared secret checked locally (Stripe,
Paddle, pawaPay, Flutterwave), a verification call to the provider (PayPal), or, for Mollie, which
signs nothing, by reading the payment back over an authenticated call. See
[Payments](payments.md).

## Configuration

Settings come from `SAWABONA_*` environment variables (and optional TOML files);
every one is listed in [Environment Variables](reference/ENV-VARS-REFERENCE.md).
