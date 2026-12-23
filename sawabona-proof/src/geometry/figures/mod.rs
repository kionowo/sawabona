//! Geometric figures: shapes with segments and transformations

use crate::geometry::params::{GeoParams, MAX_VERTEX_JITTER_FRAC};
use crate::geometry::primitives::{Point2D, Segment};
use crate::geometry::transforms::Transform;
use serde::{Deserialize, Serialize};

pub mod arrow;
pub mod circle;
pub mod cross;
pub mod ellipse;
pub mod glyph;
pub mod hexagon;
pub mod octagon;
pub mod parallelogram;
pub mod pentagon;
pub mod rectangle;
pub mod regular_polygon;
pub mod rhombus;
pub mod square;
pub mod star;
pub mod trapezoid;
pub mod triangle;

pub use arrow::Arrow;
pub use circle::Circle;
pub use cross::Cross;
pub use ellipse::Ellipse;
pub use glyph::Glyph;
pub use hexagon::Hexagon;
pub use octagon::Octagon;
pub use parallelogram::Parallelogram;
pub use pentagon::Pentagon;
pub use rectangle::Rectangle;
pub use regular_polygon::RegularPolygon;
pub use rhombus::Rhombus;
pub use square::Square;
pub use star::Star;
pub use trapezoid::Trapezoid;
pub use triangle::Triangle;

/// Bounding box for a figure
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BoundingBox {
    pub min_x: f64,
    pub min_y: f64,
    pub max_x: f64,
    pub max_y: f64,
}

impl BoundingBox {
    /// Create a new bounding box
    pub fn new(min_x: f64, min_y: f64, max_x: f64, max_y: f64) -> Self {
        BoundingBox {
            min_x,
            min_y,
            max_x,
            max_y,
        }
    }

    /// Width of the bounding box
    pub fn width(&self) -> f64 {
        self.max_x - self.min_x
    }

    /// Height of the bounding box
    pub fn height(&self) -> f64 {
        self.max_y - self.min_y
    }

    /// Center point of the bounding box
    pub fn center(&self) -> Point2D {
        Point2D::new(
            (self.min_x + self.max_x) / 2.0,
            (self.min_y + self.max_y) / 2.0,
        )
    }
}

/// Segments shorter than this are treated as degenerate. A seeded perturbation
/// that would produce one is abandoned in favour of the unperturbed baseline.
pub(crate) const MIN_SEGMENT_LEN: f64 = 1e-6;

/// Per-vertex jitter cap for simple convex polygons: 5% of the shorter
/// bounding-box extent. Large enough to make the segment set secret-dependent,
/// small enough to preserve convexity and avoid degenerate edges.
pub(crate) const JITTER_FRAC_SIMPLE: f64 = 0.05;

/// Tighter per-vertex jitter cap (2%) for complex shapes (star/cross/arrow)
/// whose recognizable topology is more sensitive to vertex displacement.
pub(crate) const JITTER_FRAC_COMPLEX: f64 = 0.02;

/// Jitter open strokes without joining them.
///
/// [`jitter_closed_loop`] connects the last displaced vertex back to the first,
/// which is right for an outline and wrong for a letter: it would weld the end
/// of one stroke to the start of the next and draw a shape that is not the
/// glyph. This displaces every vertex under the same bounded cap, then rebuilds
/// the segments **within** each stroke only.
///
/// The degeneracy guard and the `stroke_reverse` handling match the closed-loop
/// version, so a glyph behaves like every other figure under the same params.
pub(crate) fn jitter_open_strokes(
    strokes: &[Vec<Point2D>],
    bbox: BoundingBox,
    params: &GeoParams,
    max_frac: f64,
) -> Vec<Segment> {
    let base: Vec<Segment> = strokes
        .iter()
        .flat_map(|s| {
            s.windows(2)
                .map(|w| Segment::new(w[0], w[1]))
                .collect::<Vec<_>>()
        })
        .collect();
    if base.is_empty() {
        return base;
    }

    let shorter = bbox.width().abs().min(bbox.height().abs());
    let cap = max_frac * shorter;

    let mut result: Vec<Segment> = Vec::with_capacity(base.len());
    // One running index across every vertex of every stroke, so the same vertex
    // always draws the same jitter regardless of how the strokes are split.
    let mut i = 0usize;
    for stroke in strokes {
        let moved: Vec<Point2D> = stroke
            .iter()
            .map(|v| {
                let jx = (params.vertex_jitter[i % 8] / MAX_VERTEX_JITTER_FRAC) * cap;
                let jy = (params.vertex_jitter[(i + 1) % 8] / MAX_VERTEX_JITTER_FRAC) * cap;
                i += 1;
                Point2D::new(v.x + jx, v.y + jy)
            })
            .collect();
        for w in moved.windows(2) {
            result.push(Segment::new(w[0], w[1]));
        }
    }

    if result.iter().any(|s| s.length() < MIN_SEGMENT_LEN) {
        result = base;
    }

    if params.stroke_reverse {
        result.reverse();
    }

    result
}

/// Apply seeded per-vertex jitter to a closed-loop segment list.
///
/// `base` must be a closed polygon ring laid out as
/// `base[i] = (v[i], v[(i + 1) % n])` — the convention every vertex-based
/// figure in this module follows — so the vertices are recovered as the segment
/// start points. Each vertex `v[i]` is displaced by an amount derived from
/// `params.vertex_jitter` (cycled when `n > 8`), rescaled so the maximum
/// magnitude maps to `max_frac` of the figure's shorter bounding-box extent.
/// This keeps the perturbation bounded and convexity-preserving.
///
/// If any resulting segment would be shorter than [`MIN_SEGMENT_LEN`] the whole
/// perturbation is abandoned and the unperturbed `base` is used instead (a
/// degeneracy guard). Finally, when `params.stroke_reverse` is set the emitted
/// segment order is reversed.
pub(crate) fn jitter_closed_loop(
    base: &[Segment],
    bbox: BoundingBox,
    params: &GeoParams,
    max_frac: f64,
) -> Vec<Segment> {
    let n = base.len();
    if n == 0 {
        return base.to_vec();
    }

    // Absolute displacement cap, derived from the figure's shorter extent so the
    // jitter scales with the figure size. vertex_jitter values already live in
    // [-MAX_VERTEX_JITTER_FRAC, MAX_VERTEX_JITTER_FRAC]; dividing by that cap
    // renormalizes them to [-1, 1] before scaling to the absolute cap.
    let shorter = bbox.width().abs().min(bbox.height().abs());
    let cap = max_frac * shorter;

    let jittered: Vec<Point2D> = (0..n)
        .map(|i| {
            let v = base[i].start;
            let jx = (params.vertex_jitter[i % 8] / MAX_VERTEX_JITTER_FRAC) * cap;
            let jy = (params.vertex_jitter[(i + 1) % 8] / MAX_VERTEX_JITTER_FRAC) * cap;
            Point2D::new(v.x + jx, v.y + jy)
        })
        .collect();

    let mut result: Vec<Segment> = (0..n)
        .map(|i| Segment::new(jittered[i], jittered[(i + 1) % n]))
        .collect();

    // Degeneracy guard: if any edge collapsed, drop the perturbation entirely.
    if result.iter().any(|s| s.length() < MIN_SEGMENT_LEN) {
        result = base.to_vec();
    }

    if params.stroke_reverse {
        result.reverse();
    }

    result
}

/// Trait for geometric figures
pub trait Figure {
    /// Get all segments that make up the figure
    fn segments(&self) -> Vec<Segment>;

    /// Get the segments of the figure under secret-derived geometry parameters.
    ///
    /// The default implementation ignores `params` and returns the canonical
    /// [`Figure::segments`] — so v1 callers and any figure that does not opt in
    /// are byte-for-byte unchanged. v2 figures override this to apply the
    /// bounded, topology-preserving perturbations described on [`GeoParams`].
    fn segments_seeded(&self, params: &GeoParams) -> Vec<Segment> {
        let _ = params;
        self.segments()
    }

    /// Apply a transformation to the figure
    fn apply_transform(&mut self, transform: &Transform);

    /// Get the bounding box of the figure
    fn bounding_box(&self) -> BoundingBox;

    /// Get the area of the figure
    fn area(&self) -> f64;

    /// Get the perimeter of the figure
    fn perimeter(&self) -> f64 {
        self.segments().iter().map(|s| s.length()).sum()
    }

    /// Stable, canonical, human-readable descriptor of the figure.
    ///
    /// Uniquely identifies the figure *type* and its defining parameters
    /// (e.g. `"circle:r=1.000000"`, `"polygon:sides=6:r=1.000000"`). The format
    /// is deterministic — all floating-point parameters are rendered with fixed
    /// six-decimal precision so the string is byte-identical across platforms.
    ///
    /// The descriptor describes the canonical figure as it is built by a
    /// collection: in the v2 proof flow it is computed on the untransformed
    /// figure returned by `FigureCollection::get_figure`, before any tile
    /// operations are applied. It is folded into the v2 final proof key via
    /// [`crate::proof::derive_proof_key`], binding the proof to the selected
    /// primitive.
    fn descriptor(&self) -> String;
}
