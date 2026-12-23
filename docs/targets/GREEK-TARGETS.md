# Greek letters

`greek` is one of the three figure families a geometric-proof challenge can
draw from. It holds the 24 letters of the Greek alphabet, alpha to omega, each
drawn as a geometric figure. The code is
`sawabona-proof/src/targets/sets/greek.rs`.

## The three families

| Family | Figures | Code |
|---|---|---|
| `geometric_forms` | 24 geometric shapes | `sawabona-proof/src/targets/sets/geometric_forms.rs` |
| `greek` | the 24 Greek letters | `sawabona-proof/src/targets/sets/greek.rs` |
| `zodiac` | 12 zodiac signs and 12 planetary symbols | `sawabona-proof/src/targets/sets/zodiac.rs` — see [Zodiac](ZODIAC-TARGETS.md) |

All three hold 24 figures, and must. The figure is picked by its index in the
family, so a family with fewer figures would make every challenge that drew it
easier to guess. The list of drawable families, `DRAWABLE_FAMILIES`, lives in
the kernel because the client and the server must hold the same list in the
same order.

## How a letter is drawn

Every letter is uppercase, on a common box: baseline at `y = -1`, cap height at
`y = 1`, sides at `x = ±0.6`. Uppercase because the shapes are angular: a
lowercase letter leans on curves that a polyline can only approximate, and the
extra points say nothing about which letter it is. The zodiac marks use the
same box, so the families are comparable in size.

## The family is derived, never chosen

Nothing selects `greek`, and nothing can. For each challenge, the client and the
server each derive the family from the bootstrap secret and the challenge id
(`derive_target_set` in `sawabona-proof/src/proof/selection.rs`), then the
figure within it (`derive_figure_index`), under distinct domain separators. The
challenge carries neither, so someone without the license key learns neither:
the unknown is one figure in 72.

A deployment that could pin the family would announce its choice to anyone who
read its configuration, which is what deriving it prevents. The `target_set`
key in the challenge YAML is informational only — see
[Geometric Proof](../security/GEOMETRIC-PROOF.md).

No SDK takes a family argument either. The C ABI has no `target_set` parameter:
`sawabona_compute_proof_v2` derives it inside (see
`sawabona-proof-ffi/include/sawabona_proof.h`).

## What happens to the figure

The figure's descriptor is folded into the proof key, so every proof depends
on which letter was drawn. When the product requires the GPV proof, the
letter's points are also moved by a bounded, secret-derived jitter (at most 2%
of the shorter side of its bounding box) and its segment order may be reversed;
then the challenge's operations are applied in order: `rotate` (by `angle`
degrees), `mirror_h`, `mirror_v` and `translate` (by `dx`, `dy`). The kernel
extracts the geometric proof vector — twelve numbers: center (x, y), perimeter,
area, a six-bin angle histogram, segment-count parity and a normalized segment
count — and the GPV proof is an HMAC-SHA256 over it, bound to the challenge id.

## Seeing the figures

A challenge draws from `greek` about one time in three, and nothing in a
deployment selects it, so looking at these figures is only useful in tests or
when reviewing the kernel. In Rust:

```rust
use sawabona_proof::targets::sets::resolve_collection;

let greek = resolve_collection("greek").expect("a known family");
assert_eq!(greek.count(), 24);
```

## Tests

The letters' own tests are in `greek.rs`, under `#[cfg(test)]`: there are 24,
as many as in `geometric_forms`; no letter shares a figure with it; every
letter is distinct and in alphabet order; none is degenerate; and no two
strokes are welded together.
Run them with:

```bash
cargo test -p sawabona-proof greek
```
