# Sawabona documentation

Everything here is for someone **using** Sawabona: issuing licences, selling
against them, running the engine on their own infrastructure, or auditing a
proof it produced.

This documentation covers Sawabona Engine 0.2.0. The nine client SDKs remain
at 0.1.0 and are published separately.

## Start here

- **[Getting Started](GETTING-STARTED.md)** — issue and validate your first licence, with the published SDK
- **[Reference](REFERENCE.md)** — the same ground at length, plus the CLI, the
  API surface, security practices and troubleshooting
- **[License service guide](guides/LICENSE-SERVICE-GUIDE.md)** — revoke, rotate,
  transfer, heartbeats, offline tokens

## Selling your software

- **[Selling your product with Sawabona](guides/ISV-ONBOARDING.md)** — collect
  the money in **your** payment account, and have the licence stop when the
  payment does
- **[Payment provider integration](guides/PAYMENT-PROVIDER-INTEGRATION.md)** —
  wiring a provider, step by step
- **[Payment architecture](payments.md)** — the plugin design, which events
  create a licence, and whose account collects

## Reference

- **[Architecture](ARCHITECTURE.md)** — the packages, and which SDK to pick
- **[Quick reference](reference/QUICK-REFERENCE.md)** — the commands and calls you
  reach for most
- **[Environment variables](reference/ENV-VARS-REFERENCE.md)** — every prefix and
  convention
- **[API Reference](reference/API-REFERENCE.md)** — every endpoint, with request
  and response shapes. The machine-readable surface is the OpenAPI document the
  running engine serves at `/api-docs/openapi.json`, to an engine-operator key
- **[API Schemas](reference/API-SCHEMAS.md)** — the types
- **[CLI Reference](reference/CLI-REFERENCE.md)** — every command
- **[Refusal codes](reference/REFUSAL-CODES.md)** — the stable code beside every
  refusal, and what each one asks the holder to do. Four of the five licence
  refusals answer HTTP 400, so the status alone does not say which

## Client SDKs

- **[Client SDKs](SDKS.md)** — nine languages, one proof kernel, so a proof
  computed in any of them is byte-identical
- **[Using sawabona-core as a library](guides/LIBRARY-USAGE.md)** — embedding
  the engine in your own Rust binary

## Running it yourself

The BUSL's Additional Use Grant lets you run the engine on your own infrastructure to license your own software. A third-party licensing service requires a separate licence.

- **[Deployment Guide](guides/DEPLOYMENT-GUIDE.md)** — self-hosting the engine
- **[Production security checklist](security/PRODUCTION-SECURITY-CHECKLIST.md)**
  — before you take real money through it
- **[Secrets management](security/SECRETS-MANAGEMENT-GUIDE.md)**
- **[Security hardening](security/SECURITY-HARDENING.md)**
- **[Encryption at rest](security/ENCRYPTION-AT-REST.md)**

## Verifying what it produced

The proof protocol is published so an independent implementation can be written
from it, and so an auditor can check a proof without asking us. The kernel is
Apache-2.0 for the same reason.

- **[How Geometric Proof actually works](GEOMETRIC-PROOF-EXPLAINED.md)** — two
  worked examples
- **[Geometric Proof specification](security/GEOMETRIC-PROOF.md)** — the
  protocol, including how the figure family is derived rather than announced
- **[Entitlement signing (Ed25519)](security/ENTITLEMENT-SIGNING-ED25519.md)** —
  what a client can verify on its own
- **[Threat model](security/THREAT-MODEL.md)**
- **[Security overview](security/SECURITY-OVERVIEW.md)**
- **[Public algorithms, private keys](security/OPEN-SOURCE-SECURITY.md)** — why
  the algorithms are public and only the keys are not
- **[Greek figures](targets/GREEK-TARGETS.md)** ·
  **[Zodiac figures](targets/ZODIAC-TARGETS.md)** — two of the three collections
  a challenge can draw from. Which one it draws from is derived from the
  bootstrap secret and cannot be configured

## Working on Sawabona itself

The licence invites it: you may use, copy, modify and redistribute the engine to
license and distribute your own software. So the documents you need for that are
published, not kept back.

- **[Developer guide](contributing/DEVELOPER-GUIDE.md)** — the layout, the
  crates, how the pieces fit
- **[Testing](contributing/TESTING-GUIDE.md)** — the suite, and how to run it
  against a real Postgres
- **[Project structure](contributing/PROJECT-STRUCTURE.md)** — the file tree

Contribution process:
[CONTRIBUTING.md](https://github.com/kionowo/sawabona/blob/main/CONTRIBUTING.md).

---

Questions: **support@sawabona.dev**. Bugs and feature requests:
<https://github.com/kionowo/sawabona/issues>. A vulnerability goes to the email
address, not to an issue — see the repository's `SECURITY.md`.
