# How Geometric Proof Actually Works — Two Concrete Examples

## What does it bring to Sawabona?

Geometric Proof (GP) is Sawabona's **license validation protocol**. Instead of
just sending a license key to the server and getting back "yes/no", the client
must _prove_ it holds the key by answering a fresh challenge with a proof keyed
to it. The algorithm itself is public; the key is the secret.

**What it prevents:**

1. **Unbounded key sharing** — Every proof names a device, and on a
   device-capped license each new device takes one of the license's
   activations, so a shared key runs on at most as many machines as the
   license allows.
2. **Replay attacks** — Each challenge is single-use and expires after the configured TTL (default 300 seconds).
3. **Tampering in transit** — The proof is an HMAC over the challenge's seed,
   id and operations, keyed by a secret derived from the license key, so an
   altered challenge or proof fails. This does not replace TLS: the license key
   itself is sent in the challenge and validation requests, and TLS is what
   keeps it from an eavesdropper.
4. **Proof reuse** — The proof is bound to `device_hash + license_key +
   challenge_id`, so a proof captured on one machine, for one challenge, is
   worth nothing anywhere else.

**In short:** GP turns license validation into a cryptographic handshake that
binds together _who you are_ (license key), _where you are_ (device), and
_which challenge you are answering_ (challenge id). The `code_hash` folded into
the derivation is a fixed protocol constant, `SHA256("geometric_proof_core")`,
not a fingerprint of the running binary.

---

## The Full Flow (Simplified)

```
 CLIENT                                          SERVER
   |                                               |
   |  1. POST /api/v1/geometric-proof/challenge    |
   |     {license_key, product_slug, device_hash}  |
   |  -------------------------------------------> |
   |                                               |  Generate random seed
   |                                               |  Pick random operations
   |                                               |  Store challenge (single-use)
   |  2. {challenge_id, seed, ops, expires_at}     |
   |  <------------------------------------------- |
   |                                               |
   |  3. Client builds proof:                      |
   |     secret = HKDF(license_key,                |
   |                    device:code:challenge_id)  |
   |     key = figure-bound proof key (secret)     |
   |     for each op:                              |
   |       sig = HMAC(key, op_json)                |
   |     proof = HMAC(key, seed+id+all_sigs)       |
   |                                               |
   |  4. POST /api/v1/licenses/validate            |
   |     {license_key, proof: {challenge_id,       |
   |      proof}, device_fingerprint}              |
   |  -------------------------------------------> |
   |                                               |  Consume challenge (no replay)
   |                                               |  Server rebuilds same proof
   |                                               |  Constant-time compare
   |  5. {token: "eyJ...", features, ...}          |
   |  <------------------------------------------- |
   |                                               |
   |  Client now has a JWT for API access          |
```

---

## Example 1 — SIMPLE: The Square

### Setup

The server generates this challenge:

```json
{
  "challenge_id": "chal_a1b2c3d4e5f60718",
  "seed": 4200042,
  "ops": [{ "op_type": "rotate", "params": { "angle": 90 } }],
  "expires_at": "2026-12-02T10:05:00+00:00",
  "require_gpv": false,
  "proof_version": 1
}
```

### What the client does internally

**Step A: Build the figure (Square)**

The figure is not named in the challenge: client and server derive it from the
secret (one figure among 72, in three families of 24). Suppose it is the Square
of `geometric_forms`. The real tile also moves each vertex by up to 5% of the
shorter side of the figure's bounding box and may reverse the segment order,
under parameters derived from the secret; the numbers below are for the
unperturbed square.

A Square centered at origin with side=2 has 4 corners:

```
        (-1, 1) ●─────────● (1, 1)
                |           |
                |     ●     |        center = (0, 0)
                |   (0,0)   |
                |           |
       (-1,-1)  ●─────────● (1,-1)
```

4 segments:

```
  S0: (-1,-1) → ( 1,-1)   bottom edge     →  angle = 0°
  S1: ( 1,-1) → ( 1, 1)   right edge      →  angle = 90°
  S2: ( 1, 1) → (-1, 1)   top edge        →  angle = 180°
  S3: (-1, 1) → (-1,-1)   left edge       →  angle = 270°
```

**Step B: Apply operation — Rotate 90°**

The rotation matrix for 90° (π/2 radians):

```
  [ cos90  -sin90 ]   [ 0  -1 ]
  [ sin90   cos90 ] = [ 1   0 ]
```

Each point (x, y) becomes (-y, x):

```
  (-1,-1) → ( 1,-1)
  ( 1,-1) → ( 1, 1)
  ( 1, 1) → (-1, 1)
  (-1, 1) → (-1,-1)
```

Result after rotation:

```
       (-1, 1)  ●─────────● (1, 1)
                |           |
                |     ●     |        Same shape! (square is
                |   (0,0)   |        symmetric under 90° rotation)
                |           |
       (-1,-1)  ●─────────● (1,-1)
```

The square looks the same, but the _segment order and direction_ changed:

```
  S0: ( 1,-1) → ( 1, 1)   was bottom, now right    →  angle = 90°
  S1: ( 1, 1) → (-1, 1)   was right, now top       →  angle = 180°
  S2: (-1, 1) → (-1,-1)   was top, now left        →  angle = 270°
  S3: (-1,-1) → ( 1,-1)   was left, now bottom     →  angle = 0°
```

**Step C: Extract invariants (GPV — optional second proof factor)**

When a product has `require_gpv = true` and the global config `gpv.enabled = true`, the GPV is computed and verified as a **second proof factor** alongside HMAC. Here's what the GPV looks like:

```
  center_of_mass  = (0.0, 0.0)     — unchanged by rotation
  perimeter       = 8.0            — unchanged (4 sides × 2.0)
  area            = 4.0            — unchanged
  angle_histogram = [0.50, 0, 0, 0.50, 0, 0]
                     0-30° 30-60° 60-90° 90-120° 120-150° 150-180°
                     (|angle| mod 180°: 0° and 180° share bin 0, 90° and 270° bin 3)
  stroke_parity   = 0.0            — 4 segments, even
  segment_norm    = ln(4) + 1 ≈ 2.386
```

**Step D: Compute the actual proof (what really gets sent)**

```
  license_key = "saw_default-tenant_myapp_live_a1b2c3d4..."
  device_hash = "sha256_of_machine_fingerprint"
  code_hash   = SHA256("geometric_proof_core") = "4ab12e18..."

  1. Derive the bootstrap secret:
     info = "{device_hash}:{code_hash}:chal_a1b2c3d4e5f60718"
     bootstrap_secret = HKDF-SHA256(key=license_key, info=info) → 32 bytes

  2. Select the figure and derive the figure-bound proof key:
     family     = derive_target_set(bootstrap_secret, challenge_id)
     index      = derive_figure_index(bootstrap_secret, challenge_id, 24)
     descriptor = canonical descriptor of that figure
     proof_key  = HMAC-SHA256(bootstrap_secret,
                    "proof_key:" || challenge_id || "|" || descriptor) → 32 bytes

  3. Build proof payload:
     proof_data  = 4200042_u64.to_le_bytes()                →  8 bytes
     proof_data += "chal_a1b2c3d4e5f60718".as_bytes()       → 21 bytes

  4. Sign the operation:
     op_json = '{"op_type":"rotate","params":{"angle":90}}'
     op_sig  = HMAC-SHA256(proof_key, op_json)               → 32 bytes
     proof_data += op_sig

  5. Final proof:
     proof = HMAC-SHA256(proof_key, proof_data)              → 32 bytes
     send  = base64(proof)                                   → 44 chars

  6. GPV proof (only when the product requires GPV):
     gpv_proof = HMAC-SHA256(proof_key, challenge_id || canonical_gpv_bytes)
```

The server does the exact same computation in `sawabona-api`, with the kernel's
`derive_proof_key` (`sawabona-proof/src/proof/selection.rs`); the GPV proof of
step 6 is `compute_proof` in `sawabona-proof/src/proof/compute.rs`. If the
32-byte HMAC matches
(constant-time comparison) — and the GPV proof too, when required — the
license is valid. Because the descriptor is folded into the key, a different
figure yields a different key and every proof fails.

---

## Example 2 — HARDEST: The 5-Pointed Star with 3 Operations

### Setup

The server generates a complex challenge:

```json
{
  "challenge_id": "chal_9f8e7d6c5b4a3921",
  "seed": 7890123,
  "ops": [
    { "op_type": "rotate", "params": { "angle": 135 } },
    { "op_type": "mirror_h", "params": {} },
    { "op_type": "translate", "params": { "dx": 1, "dy": -1, "dz": 0 } }
  ],
  "expires_at": "2026-12-02T10:05:00+00:00",
  "require_gpv": false,
  "proof_version": 1
}
```

### What the client does internally

**Step A: Build the figure (5-pointed Star)**

Suppose the secret selected the Star-5 of `geometric_forms`. It has 10 vertices
alternating between the outer radius (R=2) and the inner radius (r=1), one every
36°, starting at −90°. The y axis points up, so V0 is the bottom tip:

```
  V0 (outer, bottom):    ( 0.000, -2.000)    ← tip
  V1 (inner):            ( 0.588, -0.809)
  V2 (outer, lower-R):   ( 1.902, -0.618)    ← tip
  V3 (inner):            ( 0.951,  0.309)
  V4 (outer, upper-R):   ( 1.176,  1.618)    ← tip
  V5 (inner, top):       ( 0.000,  1.000)
  V6 (outer, upper-L):   (-1.176,  1.618)    ← tip
  V7 (inner):            (-0.951,  0.309)
  V8 (outer, lower-L):   (-1.902, -0.618)    ← tip
  V9 (inner):            (-0.588, -0.809)
```

The star points down: one tip at the bottom (V0), two at the sides (V2, V8),
two at the top (V4, V6), with the inner valley V5 between the top two.

10 segments connecting V0→V1→V2→V3→...→V9→V0.

Each segment has a different angle, and all ten have the same length (≈1.33):
the star is regular, so an outer→inner edge mirrors the inner→outer edge beside
it. The segments zigzag in and out between the two radii.

As in Example 1, the real tile also jitters each vertex (for a star, by up to 2%
of the shorter side of its bounding box) and may reverse the segment order; the
numbers below are for the unperturbed star.

**Step B: Apply 3 operations sequentially**

**Operation 1: Rotate 135°**

Matrix for 135° (3π/4 rad):

```
  cos(135°) = -0.707     sin(135°) = 0.707

  [ -0.707  -0.707 ]
  [  0.707  -0.707 ]
```

Every point (x,y) → (-0.707x - 0.707y, 0.707x - 0.707y):

```
  V0 ( 0.000, -2.000) → ( 1.414,  1.414)
  V1 ( 0.588, -0.809) → ( 0.156,  0.988)
  V2 ( 1.902, -0.618) → (-0.908,  1.782)
  V3 ( 0.951,  0.309) → (-0.891,  0.454)
  V4 ( 1.176,  1.618) → (-1.975, -0.313)
  V5 ( 0.000,  1.000) → (-0.707, -0.707)
  V6 (-1.176,  1.618) → (-0.313, -1.975)
  V7 (-0.951,  0.309) → ( 0.454, -0.891)
  V8 (-1.902, -0.618) → ( 1.782, -0.908)
  V9 (-0.588, -0.809) → ( 0.988,  0.156)
```

The star is now rotated 135° counter-clockwise: the tip V0, which pointed down,
now points to the upper right.

**Operation 2: Mirror Horizontal (mirror_y — flip X)**

mirror_y matrix: negate all X coordinates.

```
  [ -1   0 ]
  [  0   1 ]
```

Every point (x, y) → (-x, y):

```
  V0 ( 1.414,  1.414) → (-1.414,  1.414)
  V1 ( 0.156,  0.988) → (-0.156,  0.988)
  V2 (-0.908,  1.782) → ( 0.908,  1.782)
  V3 (-0.891,  0.454) → ( 0.891,  0.454)
  V4 (-1.975, -0.313) → ( 1.975, -0.313)
  V5 (-0.707, -0.707) → ( 0.707, -0.707)
  V6 (-0.313, -1.975) → ( 0.313, -1.975)
  V7 ( 0.454, -0.891) → (-0.454, -0.891)
  V8 ( 1.782, -0.908) → (-1.782, -0.908)
  V9 ( 0.988,  0.156) → (-0.988,  0.156)
```

The star is now a mirror image, as if seen in a mirror placed along the Y axis:
V0 points to the upper left.

**Operation 3: Translate (+1, -1)**

Shift everything right by 1, down by 1:

```
  V0 (-1.414,  1.414) → (-0.414,  0.414)
  V1 (-0.156,  0.988) → ( 0.844, -0.012)
  V2 ( 0.908,  1.782) → ( 1.908,  0.782)
  V3 ( 0.891,  0.454) → ( 1.891, -0.546)
  V4 ( 1.975, -0.313) → ( 2.975, -1.313)
  V5 ( 0.707, -0.707) → ( 1.707, -1.707)
  V6 ( 0.313, -1.975) → ( 1.313, -2.975)
  V7 (-0.454, -0.891) → ( 0.546, -1.891)
  V8 (-1.782, -0.908) → (-0.782, -1.908)
  V9 (-0.988,  0.156) → ( 0.012, -0.844)
```

The whole star has shifted right and down; its vertices now average to
(1.0, -1.0), where the origin was.

**Step C: Compute the proof**

Even though 3 operations produced complex geometry, the proof computation does
not depend on the transformed geometry: the figure enters only through its
descriptor, folded into the key.

```
  1. Derive secret (same as Example 1, different challenge_id):
     info = "{device_hash}:{code_hash}:chal_9f8e7d6c5b4a3921"
     bootstrap_secret = HKDF-SHA256(key=license_key, info=info) → 32 bytes
     secret = derive_proof_key(bootstrap_secret, challenge_id, descriptor)
              (figure-bound proof key, as in Example 1)               → 32 bytes

  2. Build proof payload:
     proof_data  = 7890123_u64.to_le_bytes()                        →  8 bytes
     proof_data += "chal_9f8e7d6c5b4a3921".as_bytes()               → 21 bytes

  3. Sign EACH operation:
     op1_json = '{"op_type":"rotate","params":{"angle":135}}'
     op1_sig  = HMAC-SHA256(secret, op1_json)                        → 32 bytes

     op2_json = '{"op_type":"mirror_h","params":{}}'
     op2_sig  = HMAC-SHA256(secret, op2_json)                        → 32 bytes

     op3_json = '{"op_type":"translate","params":{"dx":1,"dy":-1,"dz":0}}'
     op3_sig  = HMAC-SHA256(secret, op3_json)                        → 32 bytes

     proof_data += op1_sig + op2_sig + op3_sig

  4. Final proof:
     proof = HMAC-SHA256(secret, proof_data)                         → 32 bytes
     send  = base64(proof)
```

Total payload signed: 8 + 21 + 32 + 32 + 32 = 125 bytes → one final 32-byte HMAC.

---

## Why the Geometry Matters (Even Though the Proof is HMAC-Based)

You might wonder: if the proof is just HMAC over the operation JSON, why bother
with geometry at all?

**Three reasons:**

1. **Figure-bound key.** The figure is drawn from the secret and its descriptor
   is folded into the proof key, so even the HMAC proof depends on which of the
   72 figures was drawn. The code is public (the kernel is Apache-2.0), so this
   is not obscurity: it is more key material derived from the license key.

2. **Dual-proof factor (GPV).** The GPV (Geometric Proof Vector) is an
   **optional second proof mechanism**. When a product has `require_gpv = true`
   and the server config has `gpv.enabled = true`, the client must send both the
   HMAC proof AND the GPV proof. The server independently rebuilds the tile,
   computes the GPV, and verifies the client's GPV proof via constant-time
   comparison. Both proofs must pass for validation to succeed.

3. **Deterministic tile.** `build_tile` is deterministic: client and server
   rebuild the same tile from the seed, the operations and the secret-derived
   parameters without ever exchanging it, which is what lets the server check
   the GPV proof. The server checks nothing about the geometry beyond that
   proof.

---

## Summary Table

| Aspect               | Example 1: Square                   | Example 2: Star-5                      |
| -------------------- | ----------------------------------- | -------------------------------------- |
| Figure               | 4 corners, 4 segments               | 10 vertices, 10 segments               |
| Operations           | 1 (rotate 90°)                      | 3 (rotate 135° + mirror_h + translate) |
| Geometric complexity | Low — square is symmetric           | High — zigzag edges, asymmetric result |
| Proof computation    | Identical mechanism                 | Identical mechanism                    |
| Proof size           | 44 chars (base64 of 32 bytes)       | 44 chars (same)                        |
| Security             | HMAC binds license+device+challenge | Same                                   |

The geometric complexity of the target and operations does NOT affect proof
security — that comes entirely from HMAC-SHA256 + HKDF key derivation.
The geometry decides which key and, with the GPV, which vector is signed; it
adds no cryptographic strength of its own.
