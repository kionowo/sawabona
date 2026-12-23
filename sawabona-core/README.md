# sawabona-core

The library behind the [Sawabona](https://sawabona.dev) licensing engine:
the domain model (products, plans, licences, devices, entitlements), licence-key
generation, configuration, the PostgreSQL schema and repositories, the
payment-provider abstraction, webhook signing and delivery, and the
challenge engine that drives the geometric proof.

Most people do not need this crate. To **run** Sawabona, use the server and
the `sawabona` CLI from the [repository](https://github.com/kionowo/sawabona)
(see [Getting started](https://docs.sawabona.dev/GETTING-STARTED/)). To
**verify** licences from your application, use a
[client SDK](https://docs.sawabona.dev/SDKS/). This crate is for building on
the engine itself, for example a payment-provider adapter.

Version 0.x: the API is not stable and may change in any minor release.

## Installation

Not on crates.io: depend on it from a checkout of this repository.

```toml
[dependencies]
sawabona-core = { path = "../sawabona/sawabona-core" }
```

## Example

Licence keys have the form
`saw_{tenant}_{product}_{env}_{random}_{checksum}`; the checksum catches typos
before any database lookup.

```rust
use sawabona_core::key_generation::{
    generate_license_key, validate_checksum, KeyEnvironment, LicenseKeyConfig,
};

let config = LicenseKeyConfig::default();
let key = generate_license_key(&config, "acme-pro", KeyEnvironment::Test, Some("acme"));
assert!(key.starts_with("saw_acme_acme-pro_test_"));
assert!(validate_checksum(&key));
```

## Features

| feature | enables |
|---|---|
| `actix-web` | `actix_web::ResponseError` for `sawabona_core::Error` |
| `miette` | `miette::Diagnostic` for `sawabona_core::Error` |

## Documentation

- User guide: <https://docs.sawabona.dev>
- API documentation: `cargo doc -p sawabona-core --open` from a checkout
- Source: <https://github.com/kionowo/sawabona>

## Licence

Business Source License 1.1 — see `LICENSE`, shipped with this crate. Production
use to license and distribute your own software is permitted by the Additional
Use Grant. Two things are not:

- offering a licensing or entitlement service to third parties — issuing,
  validating, metering or revoking licences that belong to them; and
- building this crate into a product or service, offered to others, that
  competes with or substitutes for Sawabona or a paid version of it.

The second is the one that matters most to a developer building on this crate:
building *on* the engine is what this crate is for, and the grant draws its
line at building a rival to it. `LICENSE` is the text that binds; this is a
summary. Each version converts to the Apache License 2.0 (`LICENSE-APACHE`, also
shipped with this crate) on the Change Date stated in `LICENSE`, or four years
after that version was first published, whichever comes first. The proof kernel,
[`sawabona-proof`](../sawabona-proof), is Apache-2.0.
