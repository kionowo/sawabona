//! Glyph — a figure drawn as one or more open strokes.
//!
//! Every other figure in this module is a closed outline built from parameters:
//! a circle from a radius, a star from a point count. A letter is neither. It is
//! a handful of pen strokes that do not join up — an `Α` is two legs and a
//! crossbar, and welding the crossbar's end back to the first leg's start would
//! draw something that is not the letter.
//!
//! So a glyph carries its strokes literally, and the parts of the `Figure`
//! contract that assume a closed ring are answered differently:
//!
//! - [`Figure::segments`] joins points **within** a stroke and never across two.
//! - [`Figure::area`] is zero. A stroke encloses nothing, and returning the
//!   shoelace area of a path that crosses itself would be a number with no
//!   meaning that callers could not tell from a real one.
//! - [`Figure::descriptor`] carries the glyph's name and a digest of its
//!   coordinates, so two letters can never share one.

use serde::{Deserialize, Serialize};

use super::{BoundingBox, Figure};
use crate::geometry::primitives::{Point2D, Segment};
use crate::geometry::transforms::Transform;

/// A figure drawn as open strokes — a letter, a sign, any mark that is not a
/// closed outline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Glyph {
    /// Stable identity, e.g. `"greek:alpha"`. Folded into the descriptor.
    pub name: String,
    /// One entry per pen stroke; each holds at least two points.
    pub strokes: Vec<Vec<Point2D>>,
}

impl Glyph {
    /// Build a glyph from its strokes.
    ///
    /// Strokes with fewer than two points are dropped: they would contribute no
    /// segment, and keeping them would make `descriptor` depend on something
    /// that never reaches the geometry.
    pub fn new(name: impl Into<String>, strokes: Vec<Vec<Point2D>>) -> Self {
        Glyph {
            name: name.into(),
            strokes: strokes.into_iter().filter(|s| s.len() >= 2).collect(),
        }
    }

    /// Number of points across every stroke.
    pub fn vertex_count(&self) -> usize {
        self.strokes.iter().map(|s| s.len()).sum()
    }

    /// A partial ellipse arc, as one open stroke.
    ///
    /// Crescents, bowls and hooks are arcs, not rings; sampling a full ellipse
    /// and throwing points away would give a different vertex spacing for the
    /// same visual curve, and the descriptor would move with it.
    ///
    /// Angles are radians, measured the usual way; `steps` is the number of
    /// segments, fixed by the caller so the same mark is byte-identical
    /// everywhere.
    pub fn arc_stroke(
        center: Point2D,
        rx: f64,
        ry: f64,
        from: f64,
        to: f64,
        steps: usize,
    ) -> Vec<Point2D> {
        let steps = steps.max(1);
        (0..=steps)
            .map(|i| {
                let t = from + (to - from) * (i as f64) / (steps as f64);
                Point2D::new(center.x + rx * t.cos(), center.y + ry * t.sin())
            })
            .collect()
    }

    /// A closed regular polygon approximating an ellipse, as one stroke.
    ///
    /// Letters like omicron and theta are round; a polyline is what this figure
    /// speaks, so the curve is sampled. `steps` is fixed by the caller rather
    /// than derived, so the same letter is byte-identical everywhere.
    pub fn ellipse_stroke(center: Point2D, rx: f64, ry: f64, steps: usize) -> Vec<Point2D> {
        let mut points: Vec<Point2D> = (0..steps)
            .map(|i| {
                let theta = (i as f64) * std::f64::consts::TAU / (steps as f64);
                Point2D::new(center.x + rx * theta.cos(), center.y + ry * theta.sin())
            })
            .collect();
        // Close it explicitly: a stroke never joins its own ends implicitly.
        if let Some(first) = points.first().copied() {
            points.push(first);
        }
        points
    }
}

impl Figure for Glyph {
    fn segments(&self) -> Vec<Segment> {
        self.strokes
            .iter()
            .flat_map(|stroke| {
                stroke
                    .windows(2)
                    .map(|w| Segment::new(w[0], w[1]))
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    fn segments_seeded(&self, params: &super::GeoParams) -> Vec<Segment> {
        super::jitter_open_strokes(
            &self.strokes,
            self.bounding_box(),
            params,
            super::JITTER_FRAC_COMPLEX,
        )
    }

    fn apply_transform(&mut self, transform: &Transform) {
        for stroke in &mut self.strokes {
            for point in stroke.iter_mut() {
                *point = transform.apply_point(point);
            }
        }
    }

    fn bounding_box(&self) -> BoundingBox {
        let points = || self.strokes.iter().flat_map(|s| s.iter());
        let min_x = points().map(|p| p.x).fold(f64::INFINITY, f64::min);
        let max_x = points().map(|p| p.x).fold(f64::NEG_INFINITY, f64::max);
        let min_y = points().map(|p| p.y).fold(f64::INFINITY, f64::min);
        let max_y = points().map(|p| p.y).fold(f64::NEG_INFINITY, f64::max);
        if min_x.is_finite() {
            BoundingBox::new(min_x, min_y, max_x, max_y)
        } else {
            BoundingBox::new(0.0, 0.0, 0.0, 0.0)
        }
    }

    /// Zero — an open stroke encloses nothing.
    fn area(&self) -> f64 {
        0.0
    }

    fn descriptor(&self) -> String {
        // FNV-1a over the coordinates at fixed precision. Deterministic across
        // platforms because the formatting is, and enough to keep two glyphs
        // from ever colliding on a name alone.
        let mut hash: u64 = 0xcbf29ce484222325;
        for stroke in &self.strokes {
            for point in stroke {
                for byte in format!("{:.6},{:.6};", point.x, point.y).as_bytes() {
                    hash ^= *byte as u64;
                    hash = hash.wrapping_mul(0x100000001b3);
                }
            }
            hash ^= 0xff;
            hash = hash.wrapping_mul(0x100000001b3);
        }
        format!(
            "glyph:{}:strokes={}:v={}:h={:016x}",
            self.name,
            self.strokes.len(),
            self.vertex_count(),
            hash
        )
    }
}
