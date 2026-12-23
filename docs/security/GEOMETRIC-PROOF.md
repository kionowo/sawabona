# Geometric Proof System - Complete Guide

This document explains the Geometric Proof (GP) system - the challenge-response mechanism Sawabona uses for license validation.

**Note:** The Geometric Proof system is **tenant-agnostic**: the proof itself carries no tenant context and works identically for every tenant of a multi-tenant deployment (tenant and product are encoded in the license key). It validates licenses based on geometric transformations and HMAC signatures, independent of tenant context.

---

## What is Geometric Proof?

Geometric Proof is **not a new cryptographic primitive** (like RSA or ECDSA). Its
cryptographic strength is that of HKDF-SHA256 and HMAC-SHA256, keyed by the
license key; the geometry decides which figure the key is bound to and, when the
product asks for it, which vector is signed.

### Core Concept

```
Client receives challenge: {challenge_id, seed, ops, require_gpv, proof_version}
    ↓
Client derives the bootstrap secret (HKDF-SHA256 of the license key, info device_hash:code_hash:challenge_id)
    ↓
Client derives WHICH FAMILY to draw from (derive_target_set, keyed to the secret)
    ↓
Client selects ONE figure of that family (derive_figure_index, keyed to the secret)
    ↓
Client folds the figure's descriptor into the final proof key (derive_proof_key)
    ↓
Client HMACs each operation, then seed || challenge_id || the operation HMACs,
under the proof key: the proof, always sent
    ↓
Only when require_gpv: client builds the seeded single-figure tile (secret-derived
GeoParams), applies the operations, extracts the canonical (quantized) GPV and
HMACs challenge_id || GPV under the proof key: the GPV proof
    ↓
Server reproduces the same selection, key (and tile) and compares in constant time
```

---

## System Architecture

### Core Components

1. **`sawabona-proof/src/proof/`** - Core GP algorithm (Rust, the `sawabona-proof` crate)
   - `tile.rs` — `build_tile()` builds GP tiles from seed + figure collection + operations
   - `invariants.rs` — `compute_gpv()` extracts 12-float Geometric Proof Vector
   - `compute.rs` — `compute_proof()` / `verify_proof()` for the HMAC-SHA256 GPV proof
   - `selection.rs` — `derive_target_set()`, `derive_figure_index()`, `derive_proof_key()`

2. **Target Sets** (`sawabona-proof/src/targets/sets/`) - Geometric primitives for tile generation
   - **Greek System:** the 24 Greek letters, drawn as uppercase polyline glyphs
   - **Zodiac System:** 24 figures (12 zodiac signs + 12 planetary/alchemical symbols)
   - **Geometric Forms:** 24 geometric shapes in one unified collection (`geometric_forms`)

3. **API Endpoints** (`sawabona-api/src/handlers/geometric_proof.rs` and `licenses.rs`)
   - `POST /api/v1/geometric-proof/challenge` - Generate a challenge
   - `POST /api/v1/licenses/validate` - Verify proof, bind device, issue JWT
   - `POST /api/v1/geometric-proof/prove` - Verify a proof only; answers
     `{valid, message}` and issues nothing

4. **Challenge Engine** (`sawabona-core/src/challenge/engine.rs`)
   - Generates random operations based on configuration
   - Supports weighted operation selection
   - Configurable challenge parameters (operations and weights, ops range, seed range, TTL)

5. **GPV Dual-Proof** (`sawabona-api/src/handlers/gpv.rs`, shared by both verifying endpoints)
   - When `require_gpv = true` on a product and `gpv.enabled = true` globally, both HMAC and GPV proofs must pass
   - The GPV proof is sent base64-encoded, as `proof.gpv_proof` in the
     `/licenses/validate` request (top-level `gpv_proof` on `/geometric-proof/prove`)
   - Server independently rebuilds tile, computes GPV, and verifies via constant-time comparison

### How It Works

**Geometric primitives** - Three target set families available:

- **Greek:** 24 Greek letters (α, β, γ, δ, ... ω)
- **Zodiac:** 24 figures (12 signs: Aries...Pisces + 12 symbols: Sun, Moon, planets, Earth, Salt)
- **Geometric Forms:** 24 geometric shapes in a single unified collection (`geometric_forms`)
  - Circle, Square, Triangle, Rectangle, Pentagon, Hexagon, Octagon, 3 Ellipse variants, Heptagon, Nonagon, Decagon, Dodecagon, 3 Stars, Rhombus, Trapezoid, Parallelogram, Cross, Arrow, wide ellipse, tilted ellipse

**Geometric transformations** applied to tiles:

- Rotation (by the angles the configuration allows: 90°, 180° and 270° by default)
- Horizontal/vertical mirroring
- Translation by `dx`, `dy` (the operation also carries `dz`, always `0`: the
  figures are flat)

These four are the only operations a challenge carries. A challenge is signed,
so every operation in it is a claim that the proof depends on it, and the tile
builder applies these four and nothing else. The engine refuses to load a
configuration that enables `scale`, `shear` or an unknown operation, or a
`dz_range` other than `[0, 0]`, and the generator refuses them too. Adding an
operation means implementing it in the kernel first, with a proof version bump
and new test vectors, so old clients and new servers never silently disagree.

**Feature extraction** - twelve values computed from the transformed tile, the
Geometric Proof Vector (GPV):

- Center of mass (x, y)
- Perimeter and area
- A six-bin angle histogram
- Segment-count parity and a normalized segment count

They are not invariants of the operations: translation moves the center of
mass, and rotation can move it and can change the angle histogram, which is
what makes the vector depend on the challenge.

**HMAC-based proof** - HMAC-SHA256 under the figure-bound proof key: over the
operations (the proof every client sends) and, when the product requires it,
over the GPV (the GPV proof)

### Security Model

**Security comes from:**

1. ✅ **HMAC secret** (derived from the license key via HKDF) — the sole
   cryptographic anchor. The algorithm and the geometric primitives are public
   (the proof kernel is published under Apache-2.0); their secrecy is **not** a
   security source.
   The HMAC secret is what an attacker lacks.
2. ✅ **Secret-derived key material (defense-in-depth)** — the selected
   primitive is chosen via `derive_figure_index`, its canonical descriptor is
   folded into the proof key via `derive_proof_key`, and the figure's geometry is
   secret-parameterized via `derive_geo_params` + `build_tile`. So an attacker
   who knows the target set but not the license key cannot reconstruct the GPV.
   This layers additional secret-keyed material on top of the HMAC secret; it is
   **not** hard-math cryptography (no factoring or discrete-log hardness) and
   does not rely on algorithm obscurity.
3. ✅ **Single-use challenges** — a challenge is consumed on the **first
   verification attempt, regardless of whether that attempt succeeds**. Neither
   a failed nor a successful proof can be submitted again against the same
   challenge; a fresh challenge must be requested for each attempt.
4. ✅ **Challenge expiration** — challenges expire after TTL (default: 300
   seconds; configurable via `ttl_seconds`).

**What it does not do:** keep the license key off the wire. The key itself is
sent in the challenge request and in the validation request, so it is TLS that
keeps it from an eavesdropper. The proof binds each answer to a fresh challenge
and a device; it is not a substitute for HTTPS.

---

## Usage Examples

### 1. Generate a Challenge

**Request:**

```bash
curl -X POST http://localhost:8000/api/v1/geometric-proof/challenge \
  -H "Content-Type: application/json" \
  -d '{
    "license_key": "saw_default-tenant_prod_live_a1b2c3d4e5f6a7b8c9d0_f0e1",
    "product_slug": "prod",
    "device_hash": "sha256-device-fingerprint"
  }'
```

**Response:**

```json
{
  "challenge_id": "chal_a1b2c3d4e5f6a7b8",
  "seed": 4827361,
  "ops": [
    { "op_type": "rotate", "params": { "angle": 90 } },
    { "op_type": "mirror_h", "params": {} },
    { "op_type": "translate", "params": { "dx": 1, "dy": -1, "dz": 0 } }
  ],
  "expires_at": "2026-12-02T10:05:00+00:00",
  "require_gpv": false,
  "proof_version": 1
}
```

Each operation is signed exactly as it arrives: the JSON of one `ops` entry,
`op_type` then `params` (whose keys are in alphabetical order), no whitespace.

### 2. Compute Proof (Client-Side, Rust)

```rust
// The kernel crate, Apache-2.0. `sawabona_core` re-exports the same items.
use sawabona_proof::crypto::{sha256_hex, derive_key, hmac_sha256};
use sawabona_proof::proof::{derive_target_set, derive_figure_index, figure_descriptor, derive_proof_key};

// 1. Derive the bootstrap secret
let code_hash = sha256_hex(b"geometric_proof_core");
let info = format!("{}:{}:{}", device_hash, code_hash, challenge_id);
let bootstrap_secret = derive_key(license_key.as_bytes(), info.as_bytes(), 32)?;

// 2. Select the figure and derive the figure-bound proof key:
//    proof_key = HMAC-SHA256(bootstrap_secret, "proof_key:" || challenge_id || "|" || descriptor)
let target_set = derive_target_set(&bootstrap_secret, challenge_id);
let collection = sawabona_proof::targets::resolve_collection(target_set).unwrap();
let index = derive_figure_index(&bootstrap_secret, challenge_id, collection.count());
let descriptor = figure_descriptor(collection.as_ref(), index).unwrap();
let proof_key = derive_proof_key(&bootstrap_secret, challenge_id, &descriptor);

// 3. Build proof data
let mut proof_data = Vec::new();
proof_data.extend_from_slice(&seed.to_le_bytes());
proof_data.extend_from_slice(challenge_id.as_bytes());
for op in &ops {
    let op_sig = hmac_sha256(&proof_key, serde_json::to_string(op)?.as_bytes());
    proof_data.extend_from_slice(&op_sig);
}

// 4. Final HMAC proof
let proof = hmac_sha256(&proof_key, &proof_data);
// When the product requires GPV, also send
// gpv_proof = HMAC-SHA256(proof_key, challenge_id || canonical_gpv_bytes)
// (compute_proof in sawabona-proof/src/proof/compute.rs).
use base64::Engine;
let proof_b64 = base64::engine::general_purpose::STANDARD.encode(&proof);
```

### 3. Validate License with Proof

**Request:**

```bash
curl -X POST http://localhost:8000/api/v1/licenses/validate \
  -H "Content-Type: application/json" \
  -d '{
    "license_key": "saw_default-tenant_prod_live_a1b2c3d4e5f6a7b8c9d0_f0e1",
    "proof": {
      "challenge_id": "chal_a1b2c3d4e5f6a7b8",
      "proof": "base64-encoded-hmac-proof"
    },
    "device_fingerprint": "sha256-device-fingerprint",
    "device_name": "My Workstation",
    "device_type": "desktop"
  }'
```

**Response:**

```json
{
  "token": "eyJ0eXAiOiJKV1QiLCJhbGc...",
  "features": ["export"],
  "expires_at": "2027-12-02T10:00:00+00:00",
  "plan": "prod_pro",
  "tier": "tier2",
  "environment": "live",
  "device_count": 1,
  "device_limit": 5,
  "signed_entitlement": { "schema_version": 1, "kid": "ed25519-catalog-1", "payload_b64": "...", "signature": "..." }
}
```

Abridged: the full response is in the
[API reference](../reference/API-REFERENCE.md). A refused validation answers
with an error status and a `reason` code instead.

---

## Configuration

### Built-in Defaults

The runtime ships with `ChallengeConfig::production_default()` (defined in
`sawabona-core/src/challenge/config.rs`) as the single source of truth.
The bundled YAML at `sawabona-core/config/challenges/default.yaml` mirrors
those defaults; its operative part:

```yaml
version: "1.0"
challenge_type: "geometric"
# Informational. The family a challenge draws from is derived from the
# bootstrap secret, per challenge; this setting does not pin it.
target_set: "greek"

parameters:
  max_ops: 5
  min_ops: 2
  ttl_seconds: 300
  seed_range: [1000000, 9999999]
  proof_version: 1

operations:
  - type: "rotate"
    enabled: true
    weight: 30
    params:
      angles: [90, 180, 270]
  - type: "mirror_h"
    enabled: true
    weight: 20
  - type: "mirror_v"
    enabled: true
    weight: 20
  - type: "translate"
    enabled: true
    weight: 15
    params:
      dx_range: [-2, 2]
      dy_range: [-2, 2]
      dz_range: [0, 0]   # must be [0, 0]
# scale and shear: refused at load (not applied by the proof)
```

### Loading a Custom YAML

To override the built-in defaults, point the runtime at a YAML file via
your TOML config (e.g. `config/development.toml`). A relative path is resolved
from the engine's working directory:

```toml
[challenge]
config_path = "/etc/sawabona/challenge.yaml"
```

Loading is hard-fail: a missing or invalid YAML aborts startup rather
than silently falling back. See `sawabona-core/config/challenges/default.yaml`
for the complete shipped reference and `advanced.yaml` for a higher-friction
profile (8 max ops, 60s TTL, 10M seed space, finer rotation angles).

### Storage Backend

Where pending challenges live follows one setting, `SAWABONA_REDIS__URL`.
The choice is operational, not cryptographic — see
[Several copies of the engine](../reference/ENV-VARS-REFERENCE.md#several-copies-of-the-engine):

| `SAWABONA_REDIS__URL` | Challenges are kept |
|---|---|
| unset | In process memory: one copy of the engine only. A background task purges expired entries every `cleanup_interval_secs` (default 540s = 9 min). |
| set | In Redis, under `<SAWABONA_REDIS__KEY_PREFIX>:challenge`, shared by every copy: required for ≥2 copies or rolling restarts. TTL handled natively by Redis. |

### Environment Variables

The `Environment::with_prefix("SAWABONA")` source maps env vars to TOML
keys with `__` as the path separator. Useful overrides:

```bash
# Path to a challenge YAML override (maps to [challenge].config_path)
export SAWABONA_CHALLENGE__CONFIG_PATH=/etc/sawabona/challenge.yaml

# Background cleanup interval, seconds; 0 disables the task
export SAWABONA_CHALLENGE__CLEANUP_INTERVAL_SECS=60

# Global GPV kill-switch (per-product require_gpv still applies on top)
export SAWABONA_GPV__ENABLED=true
```

---

## Target Sets

### Greek System

**24 Greek letters**:

- Vowels: α, ε, η, ι, ο, υ, ω
- Consonants: β, γ, δ, ζ, θ, κ, λ, μ, ν, ξ, π, ρ, σ, τ, φ, χ, ψ

Each letter is drawn in its uppercase form as one or more polyline strokes on a
common box (`sawabona-proof/src/targets/sets/greek.rs`).

### Zodiac System

**24 figures** (12 zodiac signs + 12 planetary/alchemical symbols, `sawabona-proof/src/targets/sets/zodiac.rs`):

- **Signs (12):** Aries, Taurus, Gemini, Cancer, Leo, Virgo, Libra, Scorpio, Sagittarius, Capricorn, Aquarius, Pisces
- **Symbols (12):** Sun, Moon, Mercury, Venus, Mars, Jupiter, Saturn, Uranus, Neptune, Pluto, Earth, Salt

Each mark is drawn as polyline strokes on the same box as the Greek letters;
rings and arcs are sampled as polylines. Same cardinality as Greek (24 figures).

### Geometric Forms System

**24 geometric shapes** in a single unified `geometric_forms` target set, organized internally into 7 categories:

| Index | Figures | Category |
|---|---|---|
| 0–3 | Circle, Square, Triangle, Rectangle | BasicShapes |
| 4–6 | Pentagon, Hexagon, Octagon | Polygons |
| 7–9 | Ellipse (horizontal, vertical, narrow) | AdvancedShapes |
| 10–13 | Heptagon, Nonagon, Decagon, Dodecagon | ExtendedPolygons |
| 14–16 | Star-5, Star-6, Star-8 | Stars |
| 17–19 | Rhombus, Trapezoid, Parallelogram | Quadrilaterals |
| 20–23 | Cross, Arrow, wide ellipse, tilted ellipse | CompositeForms |

`geometric_forms` is one of three families of 24. The other two are `greek` —
the 24 letters of the alphabet — and `zodiac` — the 12 signs and the 12
planetary and alchemical symbols.

**Nobody chooses which.** The family is derived from the bootstrap secret, per
challenge, the same way the figure index is. It is not in the challenge, not in
the response, and not a parameter any client passes:

```
family = derive_target_set(bootstrap_secret, challenge_id)   # 1 of 3
index  = derive_figure_index(bootstrap_secret, challenge_id, 24)
```

So someone who sees the challenge and the proof but does not hold the license
key does not know which collection to look at: the unknown is one figure in 72,
and neither half can be read from the traffic. All three families must hold the
same number of figures: the index is taken over the collection, so a smaller
family would shrink the unknown for every challenge that drew it.

---

## Security Considerations

### Strengths

1. **Unique Challenge-Response Protocol**
   - Different from standard JWT/OAuth flows
   - Resistant to replay: a challenge is consumed on the first verification
     attempt regardless of success, so a captured proof cannot be re-submitted
   - Binds license validation to geometric computation

2. **Keyed to the license, the device and the challenge**
   - Proves the client holds the license key the HMAC secret is derived from —
     the algorithm itself is public, so possessing it is not the gate
   - A proof computed for one device or one challenge is worth nothing for
     another

3. **Deterministic computation**
   - Same secret, seed and operations always produce the same tile and GPV
   - The server recomputes both proofs instead of trusting the client
   - Quantization keeps the GPV bytes identical across platforms

4. **Primitive-dependent proof**
   - The selected figure and its descriptor are bound into the proof key, and
     the figure's geometry is secret-parameterized, coupling the HMAC layer to
     the geometry and raising the bar for offline forgery attempts

### Limitations

1. **Not Based on Hard Mathematical Problems**
   - RSA: rests on the hardness of factoring large numbers
   - ECDSA: rests on the hardness of the elliptic-curve discrete logarithm
   - GP: Based on geometric transformations (not proven hard)

2. **Security Depends on the HMAC Secret**
   - The HMAC secret (derived from the license key) is the primary security
     anchor. On top of it, the choice of primitive is secret-derived
     (`derive_figure_index`), the primitive's canonical descriptor is folded into
     the proof key (`derive_proof_key`), and the geometry itself is
     secret-parameterized (`derive_geo_params` + `build_tile`), so an attacker who
     knows the target set but not the license key cannot reconstruct the GPV.
     None of these mechanisms are based on hard mathematical problems (factoring,
     discrete log); they provide defense-in-depth and anti-reverse-engineering
     hardening, not cryptographic hardness. Algorithm obscurity is not a security
     feature.

### Best Practices

1. **Always use HTTPS** - Protect challenge and proof in transit
2. **Validate device fingerprints** - Prevent device spoofing
3. **Enforce challenge expiration** - Prevent replay attacks
4. **Rotate a leaked license key** - the HMAC secret is derived from it
5. **Monitor for attacks** - Review failed validations and unknown-key attempts in the license audit log
6. **Keep license keys long** - 80 random bits by default; raise it with `SAWABONA_LICENSE__KEY_LENGTH`

---

## Protocol Version

There is a **single canonical protocol**, carried end-to-end in a
`proof_version` field that is always `1`:

- secret-driven figure selection (`derive_figure_index`),
- the selected primitive's descriptor folded into the proof key
  (`derive_proof_key`),
- secret-parameterized seeded geometry (`derive_geo_params` + `build_tile`),
- the canonical, 6-decimal-quantized GPV (`compute_gpv`) for cross-platform
  byte stability.

The `proof_version` field is retained as a forward-evolution hook so the
protocol *can* change later without ambiguity, but today exactly one value is
valid.

### How `proof_version` flows

```
ChallengeConfig.parameters.proof_version   (config / YAML, validated == 1)
        ↓  generate_challenge()
Challenge.proof_version                     (stamped on the stored challenge)
        ↓  challenge endpoint
ChallengeResponse.proof_version             (returned to the client)
        ↓  client compute
SDK proof computation (the kernel)          (rejects anything but 1)
        ↓  /licenses/validate or /geometric-proof/prove
verify_proof                                (server-authoritative gate: == 1)
```

### Server-authoritative

`proof_version` is read from the **stored challenge**, never from the client's
proof submission. A client cannot alter the version it was issued. Both
`verify_proof` and `validate_license` reject any stored version other than `1`
with a `400` and a clear "please upgrade your client" message before any
cryptographic work; `ChallengeConfig::validate` likewise rejects a non-1
`proof_version` at startup.

### Upgrade path

To roll a *future* protocol version:

1. Implement the new behavior behind a new arm in both the kernel the SDKs
   share and the server (`verify_proof` / `validate_license`), and widen the
   accepted-version checks.
2. Bump `proof_version` in `ChallengeParameters` (config / YAML) and the
   config validator.
3. Newly generated challenges carry the new version; clients that cannot
   compute it receive a `400` with the upgrade message rather than a silent
   proof mismatch.

---

## Implementation Details (Rust)

### Tile Building

```rust
// sawabona-proof/src/proof/tile.rs
pub fn build_tile(
    seed: u64,
    collection: &dyn FigureCollection,
    operations: &[serde_json::Value],
    figure_index: usize,
    params: &GeoParams,
) -> Result<GeoProofTile, String>
// 1. Select the SINGLE figure at `figure_index`, where
//    figure_index = derive_figure_index(bootstrap_secret, challenge_id, collection.count()).
// 2. Emit its segments via Figure::segments_seeded(params) — secret-derived
//    sampling count, phase, vertex jitter and stroke order.
// 3. Apply operations (rotate, mirror, translate) sequentially.
// 4. Return tile with transformed segments.
```

### Invariant Extraction

```rust
// sawabona-proof/src/proof/invariants.rs
pub fn compute_gpv(tile: &GeoProofTile) -> GeometricProofVector
pub fn extract_invariants(segments: &[Segment]) -> GeometricProofVector
// Returns 12-float vector: center_x, center_y, perimeter, area,
// 6 angle histogram bins, stroke_parity, segment_count_norm
```

### Proof Computation

```rust
// sawabona-proof/src/proof/compute.rs
pub fn compute_proof(gpv: &GeometricProofVector, challenge_id: &str, client_secret: &[u8]) -> Result<Vec<u8>, String>
pub fn verify_proof(gpv: &GeometricProofVector, challenge_id: &str, client_secret: &[u8], proof: &[u8]) -> Result<bool, String>
// Uses HMAC-SHA256 with constant-time comparison
```

---

## Troubleshooting

### Challenge Generation Fails

**Symptom:** `POST /api/v1/geometric-proof/challenge` returns 400 or 404

**Solutions:**

1. Verify license key is valid and active: a 404 with `reason`
   `license_not_found` means no license carries the key, a 400 with `reason`
   `license_expired`, `license_revoked`, `license_suspended` or
   `license_pending_activation` says which kind of unusable it is
2. Check `product_slug` matches the license's bound product (a 400 without a
   `reason`)

### Proof Verification Fails

**Symptom:** `POST /api/v1/licenses/validate` returns 400 (`Proof verification
failed`, `Challenge not found or expired`, `Device fingerprint does not match the
challenge-bound device`...)

**Solutions:**

1. Verify challenge hasn't expired (check TTL, default 300s) and was not
   already used: every attempt, failed or not, consumes it
2. Verify HMAC secret derivation: `HKDF(license_key, info=device_hash:code_hash:challenge_id)`
3. Verify operations are signed in the correct order
4. Check device_fingerprint matches the one used for the challenge
5. If `require_gpv = true`, ensure `proof.gpv_proof` is included

### Target set

There is nothing to configure: the family a challenge draws from is derived
from the secret, and `target_set` in the challenge YAML is informational only.
A client that computes the family any other way — or offers a choice of it —
produces proofs that fail.

---

## References

- **API Reference:** [API reference](../reference/API-REFERENCE.md) for endpoint details
- **How It Works:** [How Geometric Proof works](../GEOMETRIC-PROOF-EXPLAINED.md) for worked examples with actual math
- **Greek Target Set:** [Greek letters](../targets/GREEK-TARGETS.md)
- **Zodiac Target Set:** [Zodiac signs](../targets/ZODIAC-TARGETS.md)
- **Implementation:** the `sawabona-proof` crate (`sawabona-proof/src/proof/`)
- **Testing:** the protocol's own tests are in the repository —
  `sawabona-core/tests/gpv_dual_proof_tests.rs`,
  `sawabona-core/tests/challenge_engine_tests.rs` and
  `sawabona-core/tests/e2e_gpv_proof_test.rs`. The known-answer vector an
  independent implementation checks itself against is pinned in
  `sawabona-proof-ffi/tests/kat.rs` and in `gpv_dual_proof_tests.rs`.
