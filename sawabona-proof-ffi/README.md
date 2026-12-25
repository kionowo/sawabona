# sawabona-proof-ffi

A stable C ABI over [`sawabona-proof`](../sawabona-proof): one `cdylib` and one
header, so an SDK written in Go, C#, Java, C, C++ or Ada binds the single
canonical proof implementation instead of reimplementing it. Same code, same
byte-identical proofs as the Rust, Python and TypeScript SDKs.

## Prebuilt libraries

Each `sawabona-proof-ffi-v<version>` tag publishes a GitHub release (never
marked latest) with one archive per target: Linux x86_64 and arm64 (glibc
2.28+), macOS x86_64 and arm64, Windows x86_64 MSVC, and since 0.1.1 Windows
x86_64 MinGW (`x86_64-pc-windows-gnu`, for Go's cgo and other MinGW
toolchains, which cannot link the MSVC static library). Each holds
`include/sawabona_proof.h`, the shared and the static library under `lib/`,
and this crate's `LICENSE` and `NOTICE`; a `SHA256SUMS` covers them all. File
names, link flags and platform floors are in the release notes
(`RELEASE-NOTES-<version>.md`), with the versioning rule: adding a target
archive is a patch release; removing or renaming one, or changing the layout or
the ABI, is minor or major. The workflow is `.github/workflows/ffi-release.yml`.

## Why this crate is Apache-2.0 when the rest of the repository is not

The engine around it is under the Business Source License 1.1. This crate is
not, and the difference is deliberate.

This is the part that runs **on the machine whose software is being
restricted**. It ships inside every client — through the C ABI, the PyO3
extension and WebAssembly. A party subject to a restriction must be able to read
what enforces it, and an independent implementation of the protocol must be
writable from this crate alone, without reference to the engine's licence.

That also means the base geometry is not, and cannot be, secret: anyone holding
a client holds the figures. The protocol does not depend on their secrecy.

## What the protocol does

For a given licence, device and challenge, both sides derive a bootstrap secret
and from it, independently:

```
family = derive_target_set(bootstrap, challenge_id)        // 1 of 3
index  = derive_figure_index(bootstrap, challenge_id, 24)  // 1 of 24
```

Neither is carried in the challenge or the response: someone without the
licence key learns neither which family nor which figure — the unknown is one
in seventy-two.

The selected figure's descriptor is folded into the final proof key. The proof
every client sends is an HMAC-SHA256 under that key over the challenge's seed,
its id and an HMAC of each operation. When the product requires the second
factor, the tile is also built under secret-derived geometry parameters and the
canonical quantised proof vector is signed under the same key.

## The three families

Each holds exactly 24 figures, and that is a requirement rather than a
coincidence: the figure is chosen by index over the collection, so a smaller
family would shrink the unknown for every challenge that drew it.

| family | figures |
|---|---|
| `geometric_forms` | 24 shapes — polygons, ellipses, stars, quadrilaterals, composites |
| `greek` | the 24 letters of the Greek alphabet, as multi-stroke glyphs |
| `zodiac` | the 12 signs and the 12 classical planetary and alchemical symbols |

## Licence

Apache License 2.0. See `LICENSE` and `NOTICE`.
