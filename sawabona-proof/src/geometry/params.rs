//! Secret-derived geometry parameters.
//!
//! These sit beside the figures that consume them, not in `proof`, because
//! `geometry::figures` needs them to rasterize an outline while `proof` only
//! *derives* them. Held on the proof side they closed an import cycle:
//! `geometry::figures` → `proof::selection` → `targets::sets` →
//! `geometry::figures`. The derivation itself —
//! [`crate::proof::selection::derive_geo_params`], the HMAC and its domain
//! separator — stays where it belongs.

/// Maximum per-vertex jitter expressed as a fraction of a figure's reference
/// extent. The raw values in [`GeoParams::vertex_jitter`] live in
/// `[-MAX_VERTEX_JITTER_FRAC, MAX_VERTEX_JITTER_FRAC]`; the consuming figure
/// rescales them against its bounding box (see
/// `geometry::figures::jitter_closed_loop`).
pub const MAX_VERTEX_JITTER_FRAC: f64 = 0.05;

/// Inclusive lower bound for the curved-figure perimeter sampling count.
pub const GEO_SAMPLING_MIN: u8 = 28;
/// Inclusive upper bound for the curved-figure perimeter sampling count.
pub const GEO_SAMPLING_MAX: u8 = 36;

/// Secret-derived geometry parameters that perturb how the selected figure is
/// rasterized into segments.
///
/// Figure selection ([`crate::proof::selection::derive_figure_index`]) and
/// descriptor-bound keying ([`crate::proof::selection::derive_proof_key`])
/// decide *which* figure a proof is keyed to. This struct lets the same
/// descriptor-bound key also drive *how* that figure's outline is sampled —
/// every field is derived from a single HMAC over the final
/// [`crate::proof::selection::derive_proof_key`] key and the challenge id, so
/// client and server agree without transmitting anything, yet an attacker who
/// never recovered the key cannot reproduce the exact segment set.
///
/// All perturbations are **bounded and topology-preserving** by construction:
///
/// - `sampling_count` is clamped to `[GEO_SAMPLING_MIN, GEO_SAMPLING_MAX]`
///   (≈ the baseline 32), so curved figures never collapse to degenerate
///   near-zero-length segments and never change winding.
/// - `vertex_jitter` magnitude is capped at `MAX_VERTEX_JITTER_FRAC` of the
///   figure's reference extent (further tightened to 2% for complex shapes),
///   which preserves convexity for polygons and keeps segment lengths well
///   above the degeneracy threshold.
/// - `phase_offset` is a pure rotation of the starting sampling angle — it
///   never changes the segment count or the topology, only the phase.
/// - `stroke_reverse` only reverses the *order* of the emitted segments.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GeoParams {
    /// Number of perimeter sampling points for curved figures (circle/ellipse),
    /// clamped to `[GEO_SAMPLING_MIN, GEO_SAMPLING_MAX]`.
    pub sampling_count: u8,
    /// Angular phase offset, in radians, in `[0, 2π)` — a pure rotation of the
    /// starting sampling angle for curved figures.
    pub phase_offset: f64,
    /// Per-vertex bounded perturbation, each in
    /// `[-MAX_VERTEX_JITTER_FRAC, MAX_VERTEX_JITTER_FRAC]`. Cycled when a figure
    /// has more than 8 vertices.
    pub vertex_jitter: [f64; 8],
    /// Whether to reverse the emitted segment order.
    pub stroke_reverse: bool,
}
