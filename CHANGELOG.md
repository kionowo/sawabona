# Changelog

What changes for someone who runs this engine, newest first. Internal
refactors that change nothing an operator sees are left to the git log.

## [0.2.0] - 2026-12-29

### Breaking: four direct payment providers

The direct PayPal and Flutterwave adapters have been removed. Stripe, Paddle,
Mollie and pawaPay remain. PayPal as a payment method offered by an eligible
retained provider is not a direct PayPal integration.

- Remove retired slugs from `SAWABONA_PAYMENT_PROVIDERS`, build features and
  deployment configuration. Reconfigure any integration that called a retired
  adapter before upgrading.
- Historical database records and their migrations remain intact. The retired
  payment callbacks no longer dispatch to a provider.
- The nine independently published client SDKs stay at 0.1.0; the proof kernel
  and FFI are unchanged.

### Documentation

Getting Started now walks through issuing and validating a local development
licence without payments, using the published Python SDK. The documentation
build publishes an explicit allowlist of public files.

### Breaking: the API description is closed by default

`/api-docs/openapi.json` was public, and Swagger UI was mounted at
`/swagger-ui/index.html`, on every engine. The description maps every route,
`/admin` included — no data, but the full plan of what to try — and a
licensing engine should not hand that to strangers because an operator forgot
a setting. So closed is now what you get without one:

- **No key:** `401`.
- **A key that is not admin, or an admin key scoped to a tenant or a product
  (a gateway's):** `403`.
- **An engine-operator key** (an admin key with no tenant or product scope):
  `200` and the description.

```bash
curl -H "Authorization: ApiKey $SAWABONA_OPERATOR_KEY" \
  https://<your engine>/api-docs/openapi.json
```

- **Swagger UI is not mounted** while the description is closed: a browser page
  cannot send the key.

**To keep the previous behaviour**, set:

```bash
SAWABONA_SERVER__PUBLIC_API_DOCS=true
```

Do that on a development engine. On one others can reach, prefer the operator
key above. See `docs/reference/API-REFERENCE.md#openapi-contract` and
`docs/reference/ENV-VARS-REFERENCE.md`.

### TLS 1.3 to payment providers; no OpenSSL in the engine or its image

Every connection the engine opens is now rustls on aws-lc-rs, with the
post-quantum key exchange X25519MLKEM768 offered first:

- **Payment providers** (Paddle, Stripe, Mollie, pawaPay): **TLS 1.3 only.** All of them answer in 1.3. A provider host,
  or a TLS-intercepting proxy between your engine and it, that can only do
  1.2 now fails the call instead of being accepted.
- **Webhook deliveries to your customers' endpoints:** TLS 1.2 or 1.3, 1.3
  whenever the endpoint can. An endpoint still on 1.2 keeps receiving events.
- **Postgres:** rustls as well. `sslmode` keeps its meaning.

Trust comes from the Mozilla root store compiled into the binary, no longer
from the system CA bundle. **If you route outbound traffic through a proxy
that re-signs TLS with your own authority, payment calls will now fail** —
let the provider hosts through untouched.

The image installs no package any more: no `libssl3`, no `ca-certificates`,
no `curl`. Its `HEALTHCHECK` runs `/app/sawabona-api --healthcheck`, which
asks the server's own `/health` over the loopback. A probe of yours that
called `curl` inside the container must call that instead.

### Rust 1.100

The engine is built and checked with Rust 1.100 (`rust-toolchain.toml`, the
`rust:1.100-slim-bookworm` image, CI). Building from source fetches it through
`rustup` on the first build. The minimum Rust version the library crates
declare (`rust-version` in `sawabona-core` and `sawabona-proof`) is unchanged.
