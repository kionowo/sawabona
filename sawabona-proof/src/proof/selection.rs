//! Deterministic figure selection for geometric proofs.
//!
//! Both the client and the server independently derive *which* figure of a
//! collection a proof is keyed to, using only the shared client secret and
//! the challenge id. Because the derivation is deterministic and bias-free,
//! the two sides always agree without transmitting the index.

use crate::crypto::hmac_sha256;
use crate::targets::sets::FigureCollection;
use std::f64::consts::PI;

/// Domain-separation prefix so this HMAC can never collide with another use of
/// the same client secret.
const FIGURE_SELECTION_PREFIX: &[u8] = b"figure_selection:";
/// Domain separator for the family draw. Distinct from
/// [`FIGURE_SELECTION_PREFIX`] so the two HMACs over the same bootstrap secret
/// cannot collide: the family and the figure are two independent choices.
const TARGET_SET_SELECTION_PREFIX: &[u8] = b"target_set_selection:";

/// Domain-separation prefix for the final proof-key derivation. Distinct from
/// [`FIGURE_SELECTION_PREFIX`] so the two HMACs over the same bootstrap secret
/// can never collide.
const PROOF_KEY_PREFIX: &[u8] = b"proof_key:";

/// Domain-separation prefix for the secret-parameterized geometry derivation.
/// Distinct from the two prefixes above so the three HMACs keyed under the
/// proof material can never collide.
const GEO_PARAMS_PREFIX: &[u8] = b"geo_params:";

// The parameters this module derives are DEFINED in `geometry`, beside the
// figures that consume them. Holding them here made `geometry::figures` import
// `proof::selection`, which imports `targets::sets`, which imports
// `geometry::figures` — a three-module import cycle. Re-exported so every path
// that already existed (`proof::selection::GeoParams`, `proof::GeoParams`)
// still resolves.
pub use crate::geometry::params::{
    GeoParams, GEO_SAMPLING_MAX, GEO_SAMPLING_MIN, MAX_VERTEX_JITTER_FRAC,
};

/// Derive a figure index in `[0, count)` deterministically from the client
/// secret and challenge id.
///
/// ## Bias avoidance
///
/// A naive `value % count` over a uniform `u64` introduces modulo bias whenever
/// `count` does not evenly divide `2^64`. We eliminate it with **rejection
/// sampling**: let `limit = (u64::MAX / count) * count` be the largest multiple
/// of `count` that fits in a `u64`. Any candidate `>= limit` is discarded —
/// only candidates in `[0, limit)` are reduced modulo `count`, which keeps the
/// distribution exactly uniform.
///
/// Candidates are read as successive 8-byte little-endian windows of
/// `HMAC-SHA256(client_secret, "figure_selection:" || challenge_id)` (four
/// windows per 32-byte digest). In the astronomically unlikely event that every
/// window of one digest is rejected, the HMAC is re-keyed with an incrementing
/// little-endian counter suffix and sampling continues. For every current
/// collection (`count <= 24`) the per-window rejection probability is
/// negligible, so a single HMAC (four windows) always suffices in practice.
pub fn derive_figure_index(client_secret: &[u8], challenge_id: &str, count: usize) -> usize {
    // Degenerate collections: a single figure (or none) leaves no choice.
    if count <= 1 {
        return 0;
    }

    let count_u64 = count as u64;
    // Largest multiple of count that fits in u64 — candidates >= limit would
    // skew the modulo distribution and are rejected.
    let limit = (u64::MAX / count_u64) * count_u64;

    let mut counter: u64 = 0;
    loop {
        // HMAC(client_secret, "figure_selection:" || challenge_id [|| counter]).
        // The counter suffix is only appended after a full 32-byte digest has
        // been exhausted, so the first digest matches the documented baseline.
        let mut data = Vec::with_capacity(FIGURE_SELECTION_PREFIX.len() + challenge_id.len() + 8);
        data.extend_from_slice(FIGURE_SELECTION_PREFIX);
        data.extend_from_slice(challenge_id.as_bytes());
        if counter > 0 {
            data.extend_from_slice(&counter.to_le_bytes());
        }
        let digest = hmac_sha256(client_secret, &data);

        // Walk the digest in 8-byte little-endian windows.
        for chunk in digest.as_chunks::<8>().0 {
            let candidate = u64::from_le_bytes(*chunk);
            if candidate < limit {
                return (candidate % count_u64) as usize;
            }
        }

        // Every window rejected — re-key and retry (practically unreachable).
        counter += 1;
    }
}

/// Derive which figure family this challenge draws from.
///
/// **The family is not announced.** It used to be: the challenge carried a
/// `target_set` string and the client read it, so anyone watching the traffic
/// knew which of the three collections a proof would be computed against, and
/// widening the draw bought nothing — the unknown stayed one figure in
/// twenty-four however many families existed.
///
/// Derived from the same bootstrap secret as the figure index, under a distinct
/// domain separator, it costs an observer the family too: one figure in
/// seventy-two across three families of twenty-four.
///
/// The sampling is the same rejection loop as [`derive_figure_index`], for the
/// same reason — a plain modulo over a digest skews when the count does not
/// divide the range.
pub fn derive_target_set(client_secret: &[u8], challenge_id: &str) -> &'static str {
    let families = crate::targets::sets::DRAWABLE_FAMILIES;
    let count = families.len();
    if count <= 1 {
        return families[0];
    }

    let count_u64 = count as u64;
    let limit = (u64::MAX / count_u64) * count_u64;

    let mut counter: u64 = 0;
    loop {
        let mut data =
            Vec::with_capacity(TARGET_SET_SELECTION_PREFIX.len() + challenge_id.len() + 8);
        data.extend_from_slice(TARGET_SET_SELECTION_PREFIX);
        data.extend_from_slice(challenge_id.as_bytes());
        if counter > 0 {
            data.extend_from_slice(&counter.to_le_bytes());
        }
        let digest = hmac_sha256(client_secret, &data);

        for chunk in digest.as_chunks::<8>().0 {
            let candidate = u64::from_le_bytes(*chunk);
            if candidate < limit {
                return families[(candidate % count_u64) as usize];
            }
        }

        counter += 1;
    }
}

/// Canonical descriptor of the selected figure.
///
/// Returns the stable [`crate::geometry::figures::Figure::descriptor`] string
/// of the figure at `figure_index` in `collection`, or `None` if the index is
/// out of bounds. The descriptor is computed on the *untransformed* figure as
/// built by the collection (before any tile operations are applied), so the
/// client and server derive the byte-identical string for the same selection.
pub fn figure_descriptor(collection: &dyn FigureCollection, figure_index: usize) -> Option<String> {
    collection.get_figure(figure_index).map(|f| f.descriptor())
}

/// Derive the *final* proof key by folding the selected figure descriptor into
/// the bootstrap secret.
///
/// The bootstrap secret is the client secret — HKDF over
/// `device_hash:code_hash:challenge_id`. This binds the proof to the *selected
/// primitive* by HMAC-ing a domain-separated message containing the challenge
/// id and the figure descriptor:
///
/// ```text
/// final_key = HMAC(bootstrap_secret, "proof_key:" || challenge_id || "|" || descriptor)
/// ```
///
/// Because the descriptor changes when a different figure is selected, flipping
/// the chosen primitive changes the derived key — and therefore every proof
/// keyed under it (both the HMAC proof and the GPV proof).
pub fn derive_proof_key(
    bootstrap_secret: &[u8],
    challenge_id: &str,
    figure_descriptor: &str,
) -> Vec<u8> {
    let mut data = Vec::with_capacity(
        PROOF_KEY_PREFIX.len() + challenge_id.len() + 1 + figure_descriptor.len(),
    );
    data.extend_from_slice(PROOF_KEY_PREFIX);
    data.extend_from_slice(challenge_id.as_bytes());
    data.push(b'|');
    data.extend_from_slice(figure_descriptor.as_bytes());
    hmac_sha256(bootstrap_secret, &data)
}

/// Derive the [`GeoParams`] from the descriptor-bound proof key and the
/// challenge id.
///
/// Computes `HMAC(proof_key, "geo_params:" || challenge_id)` and unpacks the
/// 32-byte digest deterministically:
///
/// | bytes | field |
/// |---|---|
/// | `[0]`     | `sampling_count` mapped to `[GEO_SAMPLING_MIN, GEO_SAMPLING_MAX]` |
/// | `[1..5]`  | `phase_offset` as `u32` little-endian scaled to `[0, 2π)` |
/// | `[5..21]` | `vertex_jitter[0..8]`, two bytes (`u16` LE) per signed offset |
/// | `[21]`    | `stroke_reverse` = bit 0 |
///
/// Because the key is derived from the *bootstrap secret* (not the bootstrap
/// secret directly) and already folds in the selected figure descriptor, no new
/// derivation ordering is introduced — this is one more HMAC keyed under
/// material both sides already possess.
pub fn derive_geo_params(proof_key: &[u8], challenge_id: &str) -> GeoParams {
    let mut data = Vec::with_capacity(GEO_PARAMS_PREFIX.len() + challenge_id.len());
    data.extend_from_slice(GEO_PARAMS_PREFIX);
    data.extend_from_slice(challenge_id.as_bytes());
    let digest = hmac_sha256(proof_key, &data);

    // sampling_count ∈ [GEO_SAMPLING_MIN, GEO_SAMPLING_MAX] (inclusive).
    let span = GEO_SAMPLING_MAX - GEO_SAMPLING_MIN + 1;
    let sampling_count = GEO_SAMPLING_MIN + (digest[0] % span);

    // phase_offset ∈ [0, 2π): u32 LE window scaled by 2π / u32::MAX.
    let phase_raw = u32::from_le_bytes([digest[1], digest[2], digest[3], digest[4]]);
    let phase_offset = (phase_raw as f64 / u32::MAX as f64) * 2.0 * PI;

    // vertex_jitter ∈ [-MAX_VERTEX_JITTER_FRAC, MAX_VERTEX_JITTER_FRAC]^8: each
    // value is a u16 LE window mapped to [-1, 1] then scaled by the cap.
    let mut vertex_jitter = [0.0f64; 8];
    for (k, jit) in vertex_jitter.iter_mut().enumerate() {
        let base = 5 + 2 * k;
        let raw = u16::from_le_bytes([digest[base], digest[base + 1]]);
        let norm = (raw as f64 / u16::MAX as f64) * 2.0 - 1.0;
        *jit = norm * MAX_VERTEX_JITTER_FRAC;
    }

    // stroke_reverse = bit 0 of byte 21.
    let stroke_reverse = (digest[21] & 0x01) == 1;

    GeoParams {
        sampling_count,
        phase_offset,
        vertex_jitter,
        stroke_reverse,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_derive_index_deterministic() {
        let secret = b"client_secret_example";
        let a = derive_figure_index(secret, "challenge-abc", 24);
        let b = derive_figure_index(secret, "challenge-abc", 24);
        assert_eq!(a, b, "same inputs must yield the same index");
        assert!(a < 24, "index must stay within bounds");
    }

    #[test]
    fn test_derive_index_distribution_and_secret_divergence() {
        // Distribution-oriented evidence, not a single-challenge smoke check:
        // over a large sample of challenge ids the derived indices must spread
        // across many buckets, and two distinct client secrets must disagree on
        // the *majority* of challenges — a biased or poorly-mixed implementation
        // (e.g. one that collapsed onto a few indices, or barely moved with the
        // secret) would fail these thresholds.
        let secret1 =
            crate::crypto::derive_key(b"license-key-one", b"info", 32).expect("derive secret1");
        let secret2 =
            crate::crypto::derive_key(b"license-key-two", b"info", 32).expect("derive secret2");

        let count = 24usize;
        let sample = 256usize;

        let mut buckets1 = std::collections::HashSet::new();
        let mut buckets2 = std::collections::HashSet::new();
        let mut diff_count = 0usize;

        for n in 0..sample {
            let cid = format!("challenge-{n}");
            let i1 = derive_figure_index(&secret1, &cid, count);
            let i2 = derive_figure_index(&secret2, &cid, count);
            assert!(i1 < count && i2 < count, "indices must stay within bounds");
            buckets1.insert(i1);
            buckets2.insert(i2);
            if i1 != i2 {
                diff_count += 1;
            }
        }

        // Distribution: a uniform, well-mixed selector touches most of the
        // available buckets over 256 draws. Require at least half of them for
        // each secret. (Expected coverage is effectively all 24.)
        assert!(
            buckets1.len() >= count / 2 && buckets2.len() >= count / 2,
            "indices covered too few buckets: secret1 {} / secret2 {} of {}",
            buckets1.len(),
            buckets2.len(),
            count
        );

        // Divergence: distinct secrets should yield different indices for the
        // majority of challenge ids (collision probability is ~1/count each).
        assert!(
            diff_count >= sample / 2,
            "distinct secrets diverged on only {} of {} challenges",
            diff_count,
            sample
        );
    }

    #[test]
    fn test_figure_descriptor_stability() {
        // The descriptor of a fixed selection must be deterministic and must
        // round-trip identically across repeated lookups — it is the canonical
        // string folded into the proof key.
        use crate::targets::sets::BasicShapes;

        let collection = BasicShapes::new();
        let d1 = figure_descriptor(&collection, 0).expect("descriptor for index 0");
        let d2 = figure_descriptor(&collection, 0).expect("descriptor for index 0 again");
        assert_eq!(d1, d2, "descriptor must be stable across lookups");
        assert!(!d1.is_empty(), "descriptor must not be empty");

        // Out-of-bounds index yields None rather than panicking.
        assert!(
            figure_descriptor(&collection, 9999).is_none(),
            "out-of-bounds index must yield None"
        );
    }

    #[test]
    fn test_derive_proof_key_deterministic_and_descriptor_bound() {
        // Same inputs → same key; a different descriptor → a different key.
        let secret = b"bootstrap-secret-32-bytes-long!!";
        let cid = "proof-key-challenge";

        let k1 = derive_proof_key(secret, cid, "circle:r=1.000000");
        let k2 = derive_proof_key(secret, cid, "circle:r=1.000000");
        assert_eq!(k1, k2, "identical inputs must derive the same proof key");
        assert_eq!(k1.len(), 32, "proof key must be a 32-byte HMAC digest");

        // Folding a different figure descriptor must change the derived key.
        let k_other = derive_proof_key(secret, cid, "square:side=2.000000");
        assert_ne!(
            k1, k_other,
            "a different selected figure descriptor must change the proof key"
        );

        // The proof key must also differ from the raw bootstrap secret it folds.
        assert_ne!(
            k1.as_slice(),
            secret.as_slice(),
            "proof key must not equal the bootstrap secret it is derived from"
        );
    }

    #[test]
    fn test_changing_figure_changes_proof() {
        // End-to-end: two *different* selected figures of the same collection
        // must produce different descriptor-bound proof keys AND different GPV
        // proof bytes — the user-visible security property of the protocol
        // (flipping the chosen primitive changes the proof).
        use crate::proof::{build_tile, compute_gpv, compute_proof};
        use crate::targets::sets::BasicShapes;

        let collection = BasicShapes::new();
        let bootstrap = b"changing-figure-secret-32-bytes!";
        let cid = "changing-figure-challenge";
        let seed = 12345u64;

        // Pick two distinct figure indices with distinct descriptors.
        let idx_a = 0usize;
        let mut idx_b = 1usize;
        let desc_a = figure_descriptor(&collection, idx_a).expect("descriptor a");
        while idx_b < collection.count()
            && figure_descriptor(&collection, idx_b).as_deref() == Some(desc_a.as_str())
        {
            idx_b += 1;
        }
        assert!(
            idx_b < collection.count(),
            "collection must expose at least two figures with distinct descriptors"
        );
        let desc_b = figure_descriptor(&collection, idx_b).expect("descriptor b");
        assert_ne!(desc_a, desc_b, "the two selected descriptors must differ");

        // Descriptor-bound proof keys differ because the descriptor differs.
        let key_a = derive_proof_key(bootstrap, cid, &desc_a);
        let key_b = derive_proof_key(bootstrap, cid, &desc_b);
        assert_ne!(
            key_a, key_b,
            "different figures must derive different proof keys"
        );

        // GPV proof bytes differ too: each figure builds its own seeded tile and
        // is signed under its own descriptor-bound key.
        let geo_a = derive_geo_params(&key_a, cid);
        let geo_b = derive_geo_params(&key_b, cid);
        let tile_a = build_tile(seed, &collection, &[], idx_a, &geo_a).expect("tile a");
        let tile_b = build_tile(seed, &collection, &[], idx_b, &geo_b).expect("tile b");
        let proof_a = compute_proof(&compute_gpv(&tile_a), cid, &key_a).expect("proof a");
        let proof_b = compute_proof(&compute_gpv(&tile_b), cid, &key_b).expect("proof b");
        assert_ne!(
            proof_a, proof_b,
            "changing the selected figure must change the proof bytes"
        );
    }

    // ----- secret-parameterized geometry (GeoParams) -------------------------

    #[test]
    fn test_derive_geo_params_deterministic() {
        // Same proof key + challenge id → identical GeoParams in every field.
        let key = b"v2-proof-key-32-bytes-long-aaaa!";
        let cid = "geo-params-challenge";
        let a = derive_geo_params(key, cid);
        let b = derive_geo_params(key, cid);
        assert_eq!(a, b, "identical inputs must derive identical GeoParams");

        // Derived values must respect their documented bounds.
        assert!(
            a.sampling_count >= GEO_SAMPLING_MIN && a.sampling_count <= GEO_SAMPLING_MAX,
            "sampling_count {} out of [{}, {}]",
            a.sampling_count,
            GEO_SAMPLING_MIN,
            GEO_SAMPLING_MAX
        );
        assert!(
            a.phase_offset >= 0.0 && a.phase_offset < 2.0 * PI,
            "phase_offset {} out of [0, 2π)",
            a.phase_offset
        );
        for (k, j) in a.vertex_jitter.iter().enumerate() {
            assert!(
                j.abs() <= MAX_VERTEX_JITTER_FRAC + 1e-12,
                "vertex_jitter[{}] = {} exceeds the {} cap",
                k,
                j,
                MAX_VERTEX_JITTER_FRAC
            );
        }
    }

    #[test]
    fn test_derive_geo_params_sensitivity() {
        // A different proof key must move at least one field. Over a handful of
        // distinct keys the sampling_count, phase, jitter and reverse flag must
        // collectively diverge — a constant or weakly-mixed derivation fails.
        let cid = "geo-params-sensitivity";
        let base = derive_geo_params(b"key-aaaaaaaaaaaaaaaaaaaaaaaaaaa0", cid);
        let mut any_diff = false;
        for n in 1..16u8 {
            let mut key = *b"key-aaaaaaaaaaaaaaaaaaaaaaaaaaa0";
            key[31] = b'0' + (n % 10);
            key[3] = b'a' + n;
            let other = derive_geo_params(&key, cid);
            if other != base {
                any_diff = true;
            }
        }
        assert!(
            any_diff,
            "distinct proof keys must yield distinct GeoParams"
        );
    }

    #[test]
    fn test_segments_seeded_deterministic_per_figure() {
        // The same GeoParams must reproduce byte-identical segment vectors for
        // every figure type — this is what lets client and server agree.
        // `segments_seeded` is reachable on the `Box<dyn Figure>` returned by
        // `get_figure` without importing the trait (it is named in the type).
        use crate::targets::sets::{FigureCollection, GeometricForms};

        let params = derive_geo_params(b"seeded-determinism-key-32-bytes!", "seg-det");
        let collection = GeometricForms::new();
        for idx in 0..collection.count() {
            let fig = collection.get_figure(idx).expect("figure");
            let s1 = fig.segments_seeded(&params);
            let s2 = fig.segments_seeded(&params);
            assert_eq!(
                s1.len(),
                s2.len(),
                "figure {} produced a different segment count across calls",
                idx
            );
            for (a, b) in s1.iter().zip(s2.iter()) {
                assert_eq!(a.start.x, b.start.x);
                assert_eq!(a.start.y, b.start.y);
                assert_eq!(a.end.x, b.end.x);
                assert_eq!(a.end.y, b.end.y);
            }
        }
    }

    #[test]
    fn test_segments_seeded_no_degenerate_segments() {
        // For every figure in GeometricForms, under a variety of derived
        // GeoParams, no seeded segment may collapse below the degeneracy
        // threshold (the perturbation is bounded and guarded).
        use crate::targets::sets::{FigureCollection, GeometricForms};

        let collection = GeometricForms::new();
        for seed in 0..32u32 {
            let key = crate::crypto::derive_key(format!("license-{seed}").as_bytes(), b"info", 32)
                .expect("derive key");
            let params = derive_geo_params(&key, &format!("challenge-{seed}"));
            for idx in 0..collection.count() {
                let fig = collection.get_figure(idx).expect("figure");
                for seg in fig.segments_seeded(&params) {
                    assert!(
                        seg.length() > 1e-6,
                        "figure {} produced a degenerate segment (len {}) under seed {}",
                        idx,
                        seg.length(),
                        seed
                    );
                }
            }
        }
    }

    #[test]
    // `area` below is a fixture, not a circle: the vector is arbitrary and the
    // test perturbs it. Clippy reads 3.141592 as an approximation of PI and
    // says to use the constant, which would state a geometric meaning this
    // number does not have.
    #[allow(clippy::approx_constant)]
    fn test_quantized_gpv_stable_under_subquantum_noise() {
        // Two GPVs differing only by sub-1e-6 floating-point noise must produce
        // identical quantized bytes (the whole point of the quantization step),
        // even though their raw to_bytes() differ.
        use crate::proof::invariants::GeometricProofVector;

        let base = GeometricProofVector {
            center_x: 1.234567,
            center_y: -0.765432,
            perimeter: 12.345678,
            area: 3.141592,
            angle_bin_0: 0.166667,
            angle_bin_1: 0.166666,
            angle_bin_2: 0.166667,
            angle_bin_3: 0.166666,
            angle_bin_4: 0.166667,
            angle_bin_5: 0.166667,
            stroke_parity: 1.0,
            segment_count_norm: 4.234567,
        };
        // Perturb every field by ~1e-10 — far below the 1e-6 quantum.
        let noisy = GeometricProofVector {
            center_x: base.center_x + 1e-10,
            center_y: base.center_y - 2e-11,
            perimeter: base.perimeter + 3e-10,
            area: base.area - 1e-10,
            angle_bin_0: base.angle_bin_0 + 4e-11,
            angle_bin_1: base.angle_bin_1 - 1e-10,
            angle_bin_2: base.angle_bin_2 + 2e-10,
            angle_bin_3: base.angle_bin_3 - 3e-11,
            angle_bin_4: base.angle_bin_4 + 1e-10,
            angle_bin_5: base.angle_bin_5 - 2e-10,
            stroke_parity: base.stroke_parity,
            segment_count_norm: base.segment_count_norm + 5e-11,
        };
        // The canonical to_bytes() quantizes, so it absorbs the sub-quantum noise.
        assert_eq!(
            base.to_bytes(),
            noisy.to_bytes(),
            "quantized bytes must absorb sub-quantum FP noise"
        );
        // Raw little-endian f64 bytes would NOT — that is precisely why the
        // canonical encoding quantizes.
        let raw = |g: &GeometricProofVector| -> Vec<u8> {
            g.to_array()
                .iter()
                .flat_map(|f| f.to_le_bytes().to_vec())
                .collect()
        };
        assert_ne!(
            raw(&base),
            raw(&noisy),
            "raw LE bytes are expected to differ — that is why quantization exists"
        );
    }

    #[test]
    fn test_different_secrets_change_quantized_gpv() {
        // Two distinct proof keys drive different GeoParams → different seeded
        // tiles → different quantized GPV bytes for the *same* selected figure.
        use crate::proof::{build_tile, compute_gpv};
        use crate::targets::sets::GeometricForms;

        let collection = GeometricForms::new();
        let cid = "secret-divergence";
        let idx = 0usize;

        let key_a = b"secret-key-a-32-bytes-long-aaaa!";
        let key_b = b"secret-key-b-32-bytes-long-bbbb!";
        let params_a = derive_geo_params(key_a, cid);
        let params_b = derive_geo_params(key_b, cid);
        assert_ne!(
            params_a, params_b,
            "distinct keys must derive distinct params"
        );

        let tile_a = build_tile(999, &collection, &[], idx, &params_a).expect("tile a");
        let tile_b = build_tile(999, &collection, &[], idx, &params_b).expect("tile b");
        let gpv_a = compute_gpv(&tile_a);
        let gpv_b = compute_gpv(&tile_b);
        assert_ne!(
            gpv_a.to_bytes(),
            gpv_b.to_bytes(),
            "different secrets must change the quantized GPV of the same figure"
        );
    }

    #[test]
    fn test_to_bytes_is_quantized() {
        // Guard: the canonical to_bytes() quantizes each field to the 6-decimal
        // quantum before little-endian serialization (it is NOT the raw f64
        // encoding). A value with sub-quantum residue must serialize identically
        // to its quantized form.
        use crate::proof::invariants::GeometricProofVector;

        let zero = crate::proof::extract_invariants(&[]);
        let with_noise = GeometricProofVector {
            center_x: 1.000000_4e0,
            ..zero
        };
        let clean = GeometricProofVector {
            center_x: 1.0,
            ..zero
        };
        assert_eq!(
            with_noise.to_bytes(),
            clean.to_bytes(),
            "to_bytes() must quantize away sub-quantum residue"
        );
    }
}

#[cfg(test)]
mod target_set_derivation_tests {
    use super::*;
    use crate::crypto::{derive_key, sha256_hex};
    use crate::targets::sets::DRAWABLE_FAMILIES;

    fn bootstrap(license: &str, device: &str, challenge: &str) -> Vec<u8> {
        let code_hash = sha256_hex(b"geometric_proof_core");
        let info = format!("{device}:{code_hash}:{challenge}");
        derive_key(license.as_bytes(), info.as_bytes(), 32).expect("hkdf")
    }

    #[test]
    fn the_same_secret_always_derives_the_same_family() {
        // Client and server derive independently and must land together.
        let b = bootstrap("SAW-KEY", "dev", "chal_1");
        let first = derive_target_set(&b, "chal_1");
        for _ in 0..50 {
            assert_eq!(derive_target_set(&b, "chal_1"), first);
        }
    }

    #[test]
    fn a_different_challenge_moves_the_family() {
        // Otherwise the draw would be per-licence, not per-challenge.
        let seen: std::collections::HashSet<&str> = (0..60)
            .map(|i| {
                let cid = format!("chal_{i}");
                let b = bootstrap("SAW-KEY", "dev", &cid);
                derive_target_set(&b, &cid)
            })
            .collect();
        assert_eq!(
            seen.len(),
            DRAWABLE_FAMILIES.len(),
            "every family must be reachable across challenges, saw {seen:?}"
        );
    }

    #[test]
    fn the_draw_is_even() {
        // Rejection sampling, not a plain modulo: a skewed draw would make one
        // family likelier and shrink the effective unknown.
        let mut counts = std::collections::BTreeMap::new();
        let n = 3000;
        for i in 0..n {
            let cid = format!("chal_{i:012}");
            let b = bootstrap("SAW-KEY", "dev", &cid);
            *counts.entry(derive_target_set(&b, &cid)).or_insert(0usize) += 1;
        }
        let expected = n / DRAWABLE_FAMILIES.len();
        for (family, count) in &counts {
            let drift = (*count as i64 - expected as i64).abs();
            assert!(
                drift < (expected as i64) / 4,
                "{family} drew {count} of {n}, expected about {expected}"
            );
        }
    }

    #[test]
    fn the_family_and_the_figure_are_independent_draws() {
        // Distinct domain separators. If they shared one, the family would leak
        // the figure index and the two choices would be one.
        let b = bootstrap("SAW-KEY", "dev", "chal_x");
        let family = derive_target_set(&b, "chal_x");
        let index = derive_figure_index(&b, "chal_x", 24);
        let family_position = DRAWABLE_FAMILIES.iter().position(|f| *f == family).unwrap();
        // Not a proof of independence, but it catches the accident that would
        // matter: the two derivations returning the same walk of one digest.
        assert!(
            index != family_position || DRAWABLE_FAMILIES.len() == 1,
            "figure index tracks the family position"
        );
    }
}
