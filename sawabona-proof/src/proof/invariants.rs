//! Geometric invariant extraction for proof generation

use crate::geometry::primitives::{Point2D, Segment};
use crate::proof::tile::GeoProofTile;
use std::f64::consts::PI;

/// Geometric Proof Vector - 12 floating point invariants
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GeometricProofVector {
    /// Center of mass X coordinate
    pub center_x: f64,
    /// Center of mass Y coordinate
    pub center_y: f64,
    /// Total perimeter
    pub perimeter: f64,
    /// Total area (approximation)
    pub area: f64,
    /// Angle histogram bin 0 (0-30 degrees)
    pub angle_bin_0: f64,
    /// Angle histogram bin 1 (30-60 degrees)
    pub angle_bin_1: f64,
    /// Angle histogram bin 2 (60-90 degrees)
    pub angle_bin_2: f64,
    /// Angle histogram bin 3 (90-120 degrees)
    pub angle_bin_3: f64,
    /// Angle histogram bin 4 (120-150 degrees)
    pub angle_bin_4: f64,
    /// Angle histogram bin 5 (150-180 degrees)
    pub angle_bin_5: f64,
    /// Stroke parity (even/odd count)
    pub stroke_parity: f64,
    /// Segment count normalized
    pub segment_count_norm: f64,
}

impl GeometricProofVector {
    /// Convert to array of 12 floats
    pub fn to_array(&self) -> [f64; 12] {
        [
            self.center_x,
            self.center_y,
            self.perimeter,
            self.area,
            self.angle_bin_0,
            self.angle_bin_1,
            self.angle_bin_2,
            self.angle_bin_3,
            self.angle_bin_4,
            self.angle_bin_5,
            self.stroke_parity,
            self.segment_count_norm,
        ]
    }

    // QUANTIZATION
    //
    // The secret-derived geometry perturbations (sampling count, phase offset,
    // vertex jitter) involve floating-point arithmetic — `cos`/`sin`, sums,
    // square roots — whose last bit can differ by ~1 ULP across platforms (x86
    // vs ARM) or compiler optimization levels. If the GPV were serialized with
    // raw `f64::to_le_bytes()`, a 1-ULP difference would yield a completely
    // different byte string and the HMAC proof would mismatch even though both
    // sides computed "the same" figure.
    //
    // `to_bytes` therefore rounds each field to 6 significant decimal places
    // (`(x * 1e6).round() / 1e6`) before serialization. Six places matches the
    // fixed `{:.6}` precision used in every `descriptor()` string in this
    // codebase, and is comfortably sufficient for the observed invariant
    // magnitudes: center ≈ 0–2, perimeter ≈ 1–20, area ≈ 0–10, angle bins ≈ 0–1,
    // parity ∈ {0,1}, segment-count-norm ≈ 1–5. The quantum (1e-6) is far larger
    // than cross-platform FP noise (~1e-15 relative) yet far smaller than any
    // meaningful change in geometry, so it absorbs the noise without ever
    // colliding two genuinely different figures.

    /// Convert to canonical quantized bytes for cross-platform-stable hashing.
    ///
    /// Each of the 12 `f64` fields is rounded to 6 significant decimal places
    /// before little-endian serialization. See the `QUANTIZATION` note above.
    pub fn to_bytes(&self) -> Vec<u8> {
        let arr = self.to_array();
        arr.iter()
            .flat_map(|f| canonicalize_zero(quantize(*f)).to_le_bytes().to_vec())
            .collect()
    }
}

/// Round to 6 significant decimal places — the canonical GPV quantum.
fn quantize(x: f64) -> f64 {
    (x * 1e6).round() / 1e6
}

/// Map `-0.0` to canonical `+0.0`.
///
/// `quantize` collapses equal-magnitude positive and negative sub-quantum
/// residuals to zero *in value*, but a negative residual rounds to `-0.0` while
/// a positive one rounds to `+0.0`. Those have distinct IEEE-754 encodings, so
/// `f64::to_le_bytes()` would still emit different bytes for two mathematically
/// identical GPVs. Folding `-0.0` to `+0.0` before serialization restores the
/// bit-for-bit reproducibility the quantized path promises.
fn canonicalize_zero(x: f64) -> f64 {
    if x == 0.0 {
        0.0
    } else {
        x
    }
}

/// Canonicalize a single segment coordinate: quantize it to the canonical
/// quantum, then fold `-0.0` to `+0.0`.
fn canonicalize_coord(x: f64) -> f64 {
    canonicalize_zero(quantize(x))
}

/// Quantize every segment endpoint coordinate to the canonical quantum
/// *before* invariant extraction.
///
/// Discrete invariant calculations — notably `compute_angle_histogram`, whose
/// 30° bin boundaries are decided by `(angle_deg / 30.0) as usize` — are
/// sensitive to sub-ULP FP drift in the raw seeded coordinates: two compliant
/// platforms can otherwise count the same segment in adjacent bins, and no
/// amount of rounding the *final* histogram values can reconcile that. Snapping
/// the coordinates to a shared 1e-6 grid first makes the binning (and every
/// other invariant) bit-identical across platforms.
pub fn canonicalize_segments(segments: &[Segment]) -> Vec<Segment> {
    segments
        .iter()
        .map(|s| {
            Segment::new(
                Point2D::new(canonicalize_coord(s.start.x), canonicalize_coord(s.start.y)),
                Point2D::new(canonicalize_coord(s.end.x), canonicalize_coord(s.end.y)),
            )
        })
        .collect()
}

/// Compute the canonical Geometric Proof Vector from a tile.
///
/// The tile's segment coordinates are first quantized to the canonical quantum
/// via [`canonicalize_segments`], so the invariants — including the discrete
/// angle-histogram bins — are bit-identical across platforms.
///
/// # Arguments
///
/// * `tile` - The geometric proof tile
///
/// # Returns
///
/// A GeometricProofVector with 12 floating-point invariants
pub fn compute_gpv(tile: &GeoProofTile) -> GeometricProofVector {
    extract_invariants(&canonicalize_segments(tile.get_segments()))
}

/// Extract geometric invariants from segments
pub fn extract_invariants(segments: &[Segment]) -> GeometricProofVector {
    if segments.is_empty() {
        return GeometricProofVector {
            center_x: 0.0,
            center_y: 0.0,
            perimeter: 0.0,
            area: 0.0,
            angle_bin_0: 0.0,
            angle_bin_1: 0.0,
            angle_bin_2: 0.0,
            angle_bin_3: 0.0,
            angle_bin_4: 0.0,
            angle_bin_5: 0.0,
            stroke_parity: 0.0,
            segment_count_norm: 0.0,
        };
    }

    // Compute center of mass
    let (center_x, center_y) = compute_center_of_mass(segments);

    // Compute perimeter
    let perimeter = compute_perimeter(segments);

    // Compute area (shoelace formula)
    let area = compute_area(segments);

    // Compute angle histogram
    let (bin_0, bin_1, bin_2, bin_3, bin_4, bin_5) = compute_angle_histogram(segments);

    // Compute stroke parity
    let stroke_parity = (segments.len() % 2) as f64;

    // Normalize segment count
    let segment_count_norm = (segments.len() as f64).ln() + 1.0;

    GeometricProofVector {
        center_x,
        center_y,
        perimeter,
        area,
        angle_bin_0: bin_0,
        angle_bin_1: bin_1,
        angle_bin_2: bin_2,
        angle_bin_3: bin_3,
        angle_bin_4: bin_4,
        angle_bin_5: bin_5,
        stroke_parity,
        segment_count_norm,
    }
}

/// Compute center of mass from segments
fn compute_center_of_mass(segments: &[Segment]) -> (f64, f64) {
    let mut sum_x = 0.0;
    let mut sum_y = 0.0;
    let mut count = 0;

    for segment in segments {
        sum_x += segment.start.x + segment.end.x;
        sum_y += segment.start.y + segment.end.y;
        count += 2;
    }

    if count == 0 {
        (0.0, 0.0)
    } else {
        (sum_x / count as f64, sum_y / count as f64)
    }
}

/// Compute total perimeter from segments
fn compute_perimeter(segments: &[Segment]) -> f64 {
    segments.iter().map(|s| s.length()).sum()
}

/// Compute area using shoelace formula
fn compute_area(segments: &[Segment]) -> f64 {
    let mut area = 0.0;
    for segment in segments {
        area += segment.start.x * segment.end.y - segment.end.x * segment.start.y;
    }
    (area / 2.0).abs()
}

/// Compute angle histogram (6 bins of 30 degrees each)
fn compute_angle_histogram(segments: &[Segment]) -> (f64, f64, f64, f64, f64, f64) {
    let mut bins = [0.0; 6];

    for segment in segments {
        let dx = segment.end.x - segment.start.x;
        let dy = segment.end.y - segment.start.y;
        let angle_rad = dy.atan2(dx);
        let angle_deg = (angle_rad * 180.0 / PI).abs() % 180.0;

        let bin_idx = (angle_deg / 30.0) as usize;
        if bin_idx < 6 {
            bins[bin_idx] += 1.0;
        }
    }

    // Normalize bins
    let total: f64 = bins.iter().sum();
    if total > 0.0 {
        for bin in &mut bins {
            *bin /= total;
        }
    }

    (bins[0], bins[1], bins[2], bins[3], bins[4], bins[5])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geometry::Point2D;

    #[test]
    fn test_empty_segments() {
        let gpv = extract_invariants(&[]);
        assert_eq!(gpv.center_x, 0.0);
        assert_eq!(gpv.perimeter, 0.0);
    }

    #[test]
    fn test_single_segment() {
        let segment = Segment::new(Point2D::new(0.0, 0.0), Point2D::new(1.0, 1.0));
        let gpv = extract_invariants(&[segment]);
        assert!(gpv.perimeter > 0.0);
        assert!(gpv.center_x > 0.0);
    }

    #[test]
    fn test_gpv_to_array() {
        let gpv = GeometricProofVector {
            center_x: 1.0,
            center_y: 2.0,
            perimeter: 3.0,
            area: 4.0,
            angle_bin_0: 0.1,
            angle_bin_1: 0.2,
            angle_bin_2: 0.3,
            angle_bin_3: 0.4,
            angle_bin_4: 0.5,
            angle_bin_5: 0.6,
            stroke_parity: 1.0,
            segment_count_norm: 2.0,
        };
        let arr = gpv.to_array();
        assert_eq!(arr.len(), 12);
        assert_eq!(arr[0], 1.0);
    }

    #[test]
    fn test_canonicalize_segments_stabilizes_angle_bin_boundary() {
        // A segment whose direction sits exactly on the 30° boundary between
        // angle-histogram bin 0 and bin 1 (`(angle_deg / 30.0) as usize`).
        let dx = 1.0_f64;
        let dy = (30.0_f64 * PI / 180.0).tan(); // tan(30°)

        // Two sub-quantum perturbations straddling the boundary, both far below
        // the 1e-6 quantum — the kind of FP drift that differs across platforms.
        let lo = Segment::new(Point2D::new(0.0, 0.0), Point2D::new(dx, dy - 1e-12));
        let hi = Segment::new(Point2D::new(0.0, 0.0), Point2D::new(dx, dy + 1e-12));

        // Canonicalization snaps both to the same grid, so the segments — and
        // therefore the GPVs and their quantized bytes — are bit-identical and
        // cannot land in different histogram bins.
        assert_eq!(canonicalize_segments(&[lo]), canonicalize_segments(&[hi]));

        let gpv_lo = extract_invariants(&canonicalize_segments(&[lo]));
        let gpv_hi = extract_invariants(&canonicalize_segments(&[hi]));
        assert_eq!(gpv_lo.to_bytes(), gpv_hi.to_bytes());
    }

    #[test]
    fn test_quantized_zero_sign_canonicalized() {
        // Equal-magnitude, opposite-sign residuals, both well below the quantum.
        // `quantize` collapses them to zero in value but with opposite signs:
        // +1e-9 → +0.0, -1e-9 → -0.0, which have different IEEE-754 encodings.
        assert_ne!(
            quantize(1e-9).to_le_bytes(),
            quantize(-1e-9).to_le_bytes(),
            "precondition: raw quantized +0.0 and -0.0 must encode differently"
        );

        let zero = extract_invariants(&[]);
        let pos = GeometricProofVector {
            center_x: 1e-9,
            ..zero
        };
        let neg = GeometricProofVector {
            center_x: -1e-9,
            ..zero
        };

        // After zero-canonicalization the two mathematically identical GPVs
        // serialize to identical bytes.
        assert_eq!(pos.to_bytes(), neg.to_bytes());
    }
}
