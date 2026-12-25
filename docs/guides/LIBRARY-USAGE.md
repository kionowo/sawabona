# Using sawabona-core as a Library

`sawabona-core` is the engine's own library: the domain models, the licence-key
format, the database layer, configuration and the payment-provider abstraction.
Use it to build your own tooling around the engine in Rust. It is licensed like
the engine (BUSL-1.1).

If all you need is the proof protocol — to verify a proof, or to write a client
— depend on **`sawabona-proof`** instead: it has no database or server
dependencies and is Apache-2.0.

## Installation

`sawabona-proof` is on crates.io:

```toml
[dependencies]
sawabona-proof = "0.1"
```

`sawabona-core` is not: take it from the repository, by git or by path from a
checkout:

```toml
[dependencies]
sawabona-core = { git = "https://github.com/kionowo/sawabona" }
uuid = { version = "1", features = ["v4"] }
```

## Licence keys

Every key has six underscore-separated segments,
`{prefix}_{tenant}_{product}_{env}_{random_hex}_{checksum}`; the last is a
CRC-32 checksum that catches typos before a request is made.

```rust
use sawabona_core::key_generation::{
    generate_license_key, validate_checksum, KeyEnvironment, LicenseKeyConfig,
};

let key = generate_license_key(
    &LicenseKeyConfig::default(), // prefix "saw", 20 random hex characters
    "acme-pro",                   // the product's key slug, 1-8 characters
    KeyEnvironment::Test,
    Some("acme"),                 // tenant slug; None = the default tenant
);
assert!(validate_checksum(&key));
```

## A licence for that key

`License` holds only the SHA-256 of the key, never the key itself:

```rust
use sawabona_core::models::License;
use uuid::Uuid;

let (product_id, plan_id) = (Uuid::new_v4(), Uuid::new_v4());
let license = License::with_tenant(
    "acme".to_string(),
    &key,
    product_id,
    plan_id,
    5,   // max_activations
    365, // duration_days
);
assert_eq!(license.key_hash, License::hash_plaintext(&key));
```

`License::new` takes the same arguments without the tenant and uses the default
one. Storing the licence is the repositories' job (`sawabona_core::db`), against
a database migrated with `sawabona db migrate`.

## The geometric proof

The proof functions are re-exported from `sawabona-proof` under
`sawabona_core::proof`. A client turns the challenge's tile into a geometric
proof vector and signs it with the challenge id; the server recomputes and
compares:

```rust
use sawabona_core::proof::{compute_gpv, compute_proof, verify_proof, GeoProofTile};

fn prove_and_check(
    tile: &GeoProofTile,
    challenge_id: &str,
    client_secret: &[u8],
) -> Result<bool, String> {
    let gpv = compute_gpv(tile);
    let proof = compute_proof(&gpv, challenge_id, client_secret)?;
    verify_proof(&gpv, challenge_id, client_secret, &proof)
}
```

How the tile and the secret are derived from a challenge is in the
[Geometric Proof specification](../security/GEOMETRIC-PROOF.md). To validate a
licence against a running engine, use a [client SDK](../SDKS.md): it does the
whole exchange in one `validate()` call.

## API documentation

`cargo doc -p sawabona-core --open` in a checkout.
