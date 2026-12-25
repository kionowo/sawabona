# Sawabona client SDKs

Sawabona has client libraries in nine languages. Every SDK
binds the **same `sawabona-proof` geometric-proof kernel** (via a shared C ABI
keystone for the native ones), so a proof computed in any language is
byte-identical — cross-implementation parity is locked by a known-answer-test
golden vector (`433b67c2…`). Each SDK lives in its own repository under `github.com/kionowo`.

| Language | Repository |
|---|---|
| **Rust** | [`sawabona-sdk-rust`](https://github.com/kionowo/sawabona-sdk-rust) |
| **Python** | [`sawabona-sdk-py`](https://github.com/kionowo/sawabona-sdk-py) |
| **TypeScript** | [`sawabona-sdk-ts`](https://github.com/kionowo/sawabona-sdk-ts) |
| **Go** | [`sawabona-sdk-go`](https://github.com/kionowo/sawabona-sdk-go) |
| **Java** | [`sawabona-sdk-java`](https://github.com/kionowo/sawabona-sdk-java) |
| **.NET / C#** | [`sawabona-sdk-csharp`](https://github.com/kionowo/sawabona-sdk-csharp) |
| **C** | [`sawabona-sdk-c`](https://github.com/kionowo/sawabona-sdk-c) |
| **C++** | [`sawabona-sdk-cpp`](https://github.com/kionowo/sawabona-sdk-cpp) |
| **Ada** | [`sawabona-sdk-ada`](https://github.com/kionowo/sawabona-sdk-ada) |

## Installing

Every SDK is at 0.1.0 and carries the proof kernel, prebuilt: nothing to compile
in Rust.

| SDK | Install | Platforms |
|---|---|---|
| Python | `pip install sawabona-sdk` ([PyPI](https://pypi.org/project/sawabona-sdk/)) | Linux, macOS, Windows; Python 3.12 to 3.14 |
| Rust | `cargo add sawabona-sdk` ([crates.io](https://crates.io/crates/sawabona-sdk)) | wherever Rust builds; Rust 1.89+ |
| TypeScript | `npm install sawabona-sdk` ([npm](https://www.npmjs.com/package/sawabona-sdk)) | Node.js 18+ |
| Java | `dev.sawabona:sawabona-sdk:0.1.0` ([Maven Central](https://central.sonatype.com/artifact/dev.sawabona/sawabona-sdk)) | Linux, macOS, Windows; Java 22+ |
| .NET / C# | `dotnet add package Sawabona.Sdk` ([NuGet](https://www.nuget.org/packages/Sawabona.Sdk)) | Linux, macOS, Windows; .NET 8+ |
| Go | `go get github.com/kionowo/sawabona-sdk-go@v0.1.0` | Linux and macOS (x64, ARM), Windows x64; needs cgo and a C compiler |
| C | archive from the [v0.1.0 release](https://github.com/kionowo/sawabona-sdk-c/releases/tag/v0.1.0), with pkg-config and CMake files | Linux x64 and ARM |
| C++ | archive from the [v0.1.0 release](https://github.com/kionowo/sawabona-sdk-cpp/releases/tag/v0.1.0), with pkg-config and CMake files | Linux x64 and ARM |
| Ada | archive from the [v0.1.0 release](https://github.com/kionowo/sawabona-sdk-ada/releases/tag/v0.1.0), with a GPR project | Linux x64 and ARM |

Each repository's README gives the details, and how to build from a checkout.
The native kernel the SDKs link is released as
[`sawabona-proof-ffi`](https://github.com/kionowo/sawabona/releases/tag/sawabona-proof-ffi-v0.1.1);
the Rust kernel is [`sawabona-proof`](https://crates.io/crates/sawabona-proof) on crates.io.

## Which one?

All nine are licence clients with the same core surface: `validate()`, usage
tracking and the signed-entitlement check. A shared conformance suite runs the
same cases through each of them. Pick the language your application is written
in. C++ and Ada wrap the C SDK.

One difference: the Rust SDK is stateless. It keeps no local cache, so it has
no offline grace and no offline usage buffer. The other eight keep their last
validation and can answer from it while the engine is unreachable.

## Trust and production

**Signed entitlements are required, everywhere, by default.** An unsigned
answer from the engine is refused and an unsigned offline cache is never
served — in development as in production — because a licence's adversary is
the person running the machine, and an unsigned answer is one they can write.

**The hosted engine needs no configuration.** Every SDK embeds the public key
the hosted engine (`api.sawabona.dev`) signs with, so pointing a client at it
is enough. The key is compiled in, not fetched: a key fetched at runtime would
trust whoever answered, and the person running the machine can install their
own certificate authority. The embedded keys are listed in
[`hosted-trust-anchors.json`](hosted-trust-anchors.json); all nine SDKs embed
exactly those keys.

**A self-hosted engine** signs with its own key: pin it (each SDK's
`trusted_keys` / `TrustedKeys` option), reading it from
`GET /api/v1/catalog/public-key` once, out of band. A client pointed at any
other host with no key pinned refuses to start, and says how to fix it. An ISV
that registered its own signing key pins that key, with or without the hosted
one.

**Development opt-ins** exist for a local engine: accepting unsigned answers,
an unsigned offline cache, plain `http://`. Each is named in code, and each is
**refused at construction when `SAWABONA_ENVIRONMENT` is `production`, `prod`
or `staging`** (trimmed, any case; empty means unset). That is the only
variable: `ENVIRONMENT` and `NODE_ENV` mean nothing to these SDKs. Because the
default is already strict, forgetting to declare production weakens nothing;
the variable only stops a development shortcut from reaching it.

When the hosted key rotates, the new key is added to
`hosted-trust-anchors.json` and released in every SDK before the hosted engine
signs with it, and the old one is retired only after that. Keep your SDK
upgraded and a rotation needs nothing from you.

## Billing management (server-side)

Six SDKs also carry a **`BillingClient`**, for the server behind your
customers' "Plan & billing" page: read the subscription, change plan, cancel
at the end of the paid period, take the cancel back, read what the payment
provider can do, open its hosted billing portal. The calls are the same for
every provider; what a provider cannot do is said by the answer (`can_cancel`,
`can_resume`, `plan_change_billed_now`) rather than discovered by a refusal.

| Language | Where | Refusal |
|---|---|---|
| Python | `sawabona_sdk.billing.BillingClient` | `BillingRefusedError` |
| TypeScript | `sawabona-sdk/server` → `BillingClient` | `BillingRefusedError` |
| Rust | `sawabona_sdk::billing::BillingClient` | `SawabonaError::BillingRefused` |
| Go | package `billing` → `billing.New` | `billing.BillingRefusedError` |
| Java | `dev.sawabona.sdk.billing.BillingClient` | `BillingRefusedException` |
| C# | `Sawabona.Billing.BillingClient` | `BillingRefusedException` |

Every refusal carries the engine's HTTP `status`, its `reason` code when it
names one, and its `message`.

**Server only, never in the application you ship.** The billing client holds
your engine API key, which can change and cancel your customers'
subscriptions. It belongs on your server; your customers' browser talks to
your server, never to the engine. That is why **C, C++ and Ada have no billing
client**: they exist to embed licence validation in the application your
customers run, and a billing key compiled into it would be readable by anyone
who has it. The TypeScript one refuses to construct in a browser, and none of
them loads with the licence client.

**One URL rule in all six**: `https://`, or plain `http://` to a loopback
address for local development — refused whenever `SAWABONA_ENVIRONMENT` says
`production`, `prod` or `staging`. A URL carrying credentials is refused.

Any other language can call the same routes over HTTP; see the
[API reference](reference/API-REFERENCE.md#subscription).

## Quickstart (Python)

```python
from sawabona_sdk import LicenseClient

with LicenseClient(
    "http://localhost:8000", "<license-key>", "my-app",
    allow_insecure_http=True,      # a local engine over plain HTTP; drop it for https
    allow_unsigned_fallback=True,  # a local engine with no signing key; pin its key instead
) as client:
    result = client.validate()
    print(result.is_valid(), result.features)
```

The SDK fetches the geometric-proof challenge, solves it, and submits the proof
— you call `validate()` once. New to the flow? See
**[Getting Started](./GETTING-STARTED.md)**.
