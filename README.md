# Sawabona

[![Licence](https://img.shields.io/badge/licence-BUSL--1.1-blue.svg)](LICENSE)
[![Proof kernel](https://img.shields.io/badge/proof%20kernel-Apache--2.0-green.svg)](sawabona-proof/LICENSE)

Licensing and payments for software you sell. Issue licences, take the money in
**your own** payment account, have the licence stop when the payment does — and
let anyone verify a licence offline, without asking us or you.

*Sawabona* is the Zulu greeting "I see you" — recognising the person in front
of you, which is what a licence does for a customer.

A licence check is not a yes/no over the wire. The client and the server each
derive a figure from a shared secret and prove they drew the same one, so a
recorded answer cannot be replayed and an observer learns neither the figure nor
which family it came from.

## Install

The server and the CLI are not published on crates.io. Build and run them from
source (Rust 1.100, pinned in `rust-toolchain.toml`; PostgreSQL 15 or 16, the
versions CI runs against — the migrations need 13 or later). Run these from the
repository root:

```bash
cp .env.example .env                    # set SAWABONA_DATABASE__URL
cargo run -p sawabona-cli -- db migrate # create the schema (the CLI binary is `sawabona`)
cargo run -p sawabona-api               # serves on 127.0.0.1:8000
```

`cargo install --path sawabona-cli` puts `sawabona` on your `PATH`.

**Engine 0.2.0:** see the [tagged source and release downloads](https://github.com/kionowo/sawabona/releases/tag/v0.2.0).
The release workflows build server and CLI archives and the container image
`ghcr.io/kionowo/sawabona/sawabona-api:0.2.0`. The proof kernel and SDKs have
independent versions. See [the changelog](CHANGELOG.md) for upgrade notes.

## Quickstart

Follow the [Getting Started guide](docs/GETTING-STARTED.md) to start the engine,
install the published Python SDK and run the local example. It issues and
validates a real development licence without any payment provider.

## Client SDKs

Nine languages, one kernel — a proof computed in any of them is byte-identical,
because they all run the same Rust crate:

| | | |
|---|---|---|
| Python | Rust | TypeScript |
| Go | Java | C# |
| C | C++ | Ada |

The native ones bind a shared C ABI; Python uses PyO3 and TypeScript
WebAssembly. See **[docs/SDKS.md](docs/SDKS.md)**.

## Payment providers

Sawabona supports four direct payment providers: Stripe, Paddle, Mollie and pawaPay. The former direct PayPal and Flutterwave adapters have been removed. Historical database records and schema migrations are retained; they are not active integrations. PayPal as a payment method through an eligible retained provider is separate. Each adapter is a separate crate, opted into at build time. Sawabona does not hold the money: the customer pays
into **your** account and the engine reacts to the provider's webhook.

## Documentation

**New here? → [Getting started](docs/GETTING-STARTED.md)** — issue and validate your first licence.

- [Selling your product with Sawabona](docs/guides/ISV-ONBOARDING.md) — your
  payment account, your prices, seats and activations
- [API reference](docs/reference/API-REFERENCE.md) ·
  [CLI reference](docs/reference/CLI-REFERENCE.md) ·
  [Refusal codes](docs/reference/REFUSAL-CODES.md)
- [Running it yourself](docs/guides/DEPLOYMENT-GUIDE.md) — the licence permits
  it, and these documents are written for it
- [Geometric Proof specification](docs/security/GEOMETRIC-PROOF.md) — enough to
  write an independent implementation and to audit a proof we produced

Everything published: **[docs/index.md](docs/index.md)**.

Working on the engine itself: **[CONTRIBUTING.md](CONTRIBUTING.md)**.

## Licence

**The engine is source-available, not open source.** Business Source License
1.1, converting to Apache-2.0 on **2030-12-23**. You may use it to license and
distribute your own software — in production, commercially, on infrastructure
you run yourself. You may not:

- use it to provide a third party with a licensing or entitlement service —
  issuing, validating, metering or revoking licences that belong to them; or
- build it into a product or service, offered to others, that competes with or
  substitutes for Sawabona or a paid version of it.

Reading, building, running, auditing it and verifying any proof it produces are
unrestricted. [`LICENSE`](LICENSE) is the text that binds; this is a summary of
it.

**The proof kernel is Apache-2.0**, and so is every SDK. They are the part that
runs on the machine whose software is being restricted, and a party subject to a
restriction must be able to read what enforces it. An independent implementation
of the proof protocol can be written from `sawabona-proof` alone.

For alternative arrangements: support@sawabona.dev
