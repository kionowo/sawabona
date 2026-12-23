//! Zodiac — the 12 signs and 12 planetary symbols, as geometric figures.
//!
//! `zodiac` was the last of the protocol's three families still resolving to
//! `GeometricForms`: a challenge naming it drew the same figures as one naming
//! `geometric_forms`, so the third family existed as a label.
//!
//! **Twelve signs are not enough.** The figure is chosen by index over the
//! collection, so a family holding twelve would halve the unknown against the
//! twenty-four of the other two. The twelve classical planetary and alchemical
//! symbols complete it — the same kind of mark, drawn the same way, from the
//! same tradition.
//!
//! They are glyphs, not pictures. That is why this family works and why an
//! animal alphabet would not: a mark like ♄ is three pen strokes, while a
//! recognisable ox is a drawing, and a polyline coarse enough to be practical
//! would stop being distinguishable from a coarse dog.
//!
//! Same box as the Greek letters — baseline `y = -1`, cap height `y = 1`, sides
//! at `x = ±0.6` — so the two families are comparable in extent.

use serde::{Deserialize, Serialize};
use std::f64::consts::PI;

use super::FigureCollection;
use crate::geometry::figures::{Figure, Glyph};
use crate::geometry::primitives::Point2D;

fn p(x: f64, y: f64) -> Point2D {
    Point2D::new(x, y)
}

/// A full ring, 12 samples.
fn ring(cx: f64, cy: f64, r: f64) -> Vec<Point2D> {
    Glyph::ellipse_stroke(p(cx, cy), r, r, 12)
}

/// An arc, 8 samples.
fn arc(cx: f64, cy: f64, rx: f64, ry: f64, from: f64, to: f64) -> Vec<Point2D> {
    Glyph::arc_stroke(p(cx, cy), rx, ry, from, to, 8)
}

/// The 12 zodiac signs followed by the 12 planetary and alchemical symbols.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ZodiacSigns {
    marks: Vec<Glyph>,
}

impl ZodiacSigns {
    pub fn new() -> Self {
        ZodiacSigns {
            marks: vec![
                // ── the twelve signs ──
                // ♈ Aries — two horns over a stem
                Glyph::new(
                    "zodiac:aries",
                    vec![
                        arc(-0.3, 0.4, 0.3, 0.45, 0.0, PI),
                        arc(0.3, 0.4, 0.3, 0.45, 0.0, PI),
                        vec![p(0.0, 0.4), p(0.0, -1.0)],
                    ],
                ),
                // ♉ Taurus — a ring under horns
                Glyph::new(
                    "zodiac:taurus",
                    vec![ring(0.0, -0.4, 0.45), arc(0.0, 0.35, 0.5, 0.4, 0.0, PI)],
                ),
                // ♊ Gemini — two uprights between two bars
                Glyph::new(
                    "zodiac:gemini",
                    vec![
                        vec![p(-0.35, 0.8), p(-0.35, -0.8)],
                        vec![p(0.35, 0.8), p(0.35, -0.8)],
                        vec![p(-0.6, 0.8), p(0.6, 0.8)],
                        vec![p(-0.6, -0.8), p(0.6, -0.8)],
                    ],
                ),
                // ♋ Cancer — two claws facing away
                Glyph::new(
                    "zodiac:cancer",
                    vec![
                        arc(-0.15, 0.35, 0.45, 0.35, 0.0, PI),
                        ring(-0.55, 0.3, 0.15),
                        arc(0.15, -0.35, 0.45, 0.35, PI, 2.0 * PI),
                        ring(0.55, -0.3, 0.15),
                    ],
                ),
                // ♌ Leo — a loop with a curling tail
                Glyph::new(
                    "zodiac:leo",
                    vec![
                        ring(-0.3, -0.45, 0.3),
                        arc(0.0, 0.25, 0.4, 0.5, PI, 2.2 * PI),
                        arc(0.45, -0.5, 0.2, 0.3, 1.2 * PI, 2.6 * PI),
                    ],
                ),
                // ♍ Virgo — an M closed by a loop
                Glyph::new(
                    "zodiac:virgo",
                    vec![
                        vec![
                            p(-0.6, -0.8),
                            p(-0.6, 0.6),
                            p(-0.2, -0.4),
                            p(-0.2, 0.6),
                            p(0.2, -0.4),
                            p(0.2, 0.6),
                        ],
                        arc(0.35, -0.2, 0.35, 0.45, 0.4 * PI, 1.8 * PI),
                    ],
                ),
                // ♎ Libra — a bar under a rising arc
                Glyph::new(
                    "zodiac:libra",
                    vec![
                        vec![p(-0.6, -0.7), p(0.6, -0.7)],
                        vec![p(-0.6, -0.2), p(-0.25, -0.2)],
                        arc(0.0, -0.2, 0.35, 0.55, 0.0, PI),
                        vec![p(0.25, -0.2), p(0.6, -0.2)],
                    ],
                ),
                // ♏ Scorpio — an M with a barbed tail
                Glyph::new(
                    "zodiac:scorpio",
                    vec![
                        vec![
                            p(-0.6, -0.6),
                            p(-0.6, 0.6),
                            p(-0.2, -0.3),
                            p(-0.2, 0.6),
                            p(0.2, -0.3),
                            p(0.2, 0.6),
                            p(0.5, -0.4),
                        ],
                        vec![p(0.5, -0.4), p(0.6, -0.15)],
                        vec![p(0.5, -0.4), p(0.25, -0.5)],
                    ],
                ),
                // ♐ Sagittarius — an arrow crossed by a bar
                Glyph::new(
                    "zodiac:sagittarius",
                    vec![
                        vec![p(-0.55, -0.75), p(0.5, 0.7)],
                        vec![p(0.5, 0.7), p(0.05, 0.7)],
                        vec![p(0.5, 0.7), p(0.5, 0.2)],
                        vec![p(-0.35, 0.05), p(0.1, -0.25)],
                    ],
                ),
                // ♑ Capricorn — a V running into a loop
                Glyph::new(
                    "zodiac:capricorn",
                    vec![
                        vec![p(-0.6, 0.7), p(-0.2, -0.5), p(0.1, 0.35)],
                        arc(0.3, -0.1, 0.3, 0.45, 0.5 * PI, 2.0 * PI),
                        ring(0.3, -0.6, 0.25),
                    ],
                ),
                // ♒ Aquarius — two waves
                Glyph::new(
                    "zodiac:aquarius",
                    vec![
                        vec![
                            p(-0.6, 0.15),
                            p(-0.3, 0.45),
                            p(0.0, 0.15),
                            p(0.3, 0.45),
                            p(0.6, 0.15),
                        ],
                        vec![
                            p(-0.6, -0.45),
                            p(-0.3, -0.15),
                            p(0.0, -0.45),
                            p(0.3, -0.15),
                            p(0.6, -0.45),
                        ],
                    ],
                ),
                // ♓ Pisces — two arcs tied by a bar
                Glyph::new(
                    "zodiac:pisces",
                    vec![
                        arc(-0.55, 0.0, 0.35, 0.85, -0.5 * PI, 0.5 * PI),
                        arc(0.55, 0.0, 0.35, 0.85, 0.5 * PI, 1.5 * PI),
                        vec![p(-0.35, 0.0), p(0.35, 0.0)],
                    ],
                ),
                // ── the twelve symbols ──
                // ☉ Sun — a ring around a point
                Glyph::new("zodiac:sun", vec![ring(0.0, 0.0, 0.7), ring(0.0, 0.0, 0.1)]),
                // ☽ Moon — a crescent
                Glyph::new(
                    "zodiac:moon",
                    vec![
                        arc(0.15, 0.0, 0.7, 0.9, 0.55 * PI, 1.45 * PI),
                        arc(-0.15, 0.0, 0.45, 0.7, 0.6 * PI, 1.4 * PI),
                    ],
                ),
                // ☿ Mercury — horns, ring, cross
                Glyph::new(
                    "zodiac:mercury",
                    vec![
                        arc(0.0, 0.65, 0.3, 0.3, 0.0, PI),
                        ring(0.0, 0.15, 0.35),
                        vec![p(0.0, -0.2), p(0.0, -0.9)],
                        vec![p(-0.3, -0.6), p(0.3, -0.6)],
                    ],
                ),
                // ♀ Venus — ring over a cross
                Glyph::new(
                    "zodiac:venus",
                    vec![
                        ring(0.0, 0.35, 0.45),
                        vec![p(0.0, -0.1), p(0.0, -0.95)],
                        vec![p(-0.35, -0.6), p(0.35, -0.6)],
                    ],
                ),
                // ♂ Mars — ring with an arrow
                Glyph::new(
                    "zodiac:mars",
                    vec![
                        ring(-0.15, -0.25, 0.45),
                        vec![p(0.15, 0.05), p(0.6, 0.6)],
                        vec![p(0.6, 0.6), p(0.2, 0.6)],
                        vec![p(0.6, 0.6), p(0.6, 0.2)],
                    ],
                ),
                // ♃ Jupiter — the figure four
                Glyph::new(
                    "zodiac:jupiter",
                    vec![
                        arc(-0.15, 0.5, 0.35, 0.4, 0.5 * PI, 1.6 * PI),
                        vec![p(-0.15, 0.9), p(0.35, -0.85)],
                        vec![p(-0.5, -0.55), p(0.6, -0.55)],
                    ],
                ),
                // ♄ Saturn — a scythe
                Glyph::new(
                    "zodiac:saturn",
                    vec![
                        vec![p(-0.4, 0.9), p(-0.4, -0.3)],
                        vec![p(-0.65, 0.5), p(-0.1, 0.5)],
                        arc(0.05, -0.45, 0.45, 0.5, PI, 2.4 * PI),
                    ],
                ),
                // ♅ Uranus — a ring under a crossed staff
                Glyph::new(
                    "zodiac:uranus",
                    vec![
                        ring(0.0, -0.6, 0.25),
                        vec![p(0.0, -0.35), p(0.0, 0.9)],
                        vec![p(-0.45, 0.45), p(0.45, 0.45)],
                        arc(-0.45, 0.45, 0.2, 0.35, -0.5 * PI, 0.5 * PI),
                        arc(0.45, 0.45, 0.2, 0.35, 0.5 * PI, 1.5 * PI),
                    ],
                ),
                // ♆ Neptune — a trident
                Glyph::new(
                    "zodiac:neptune",
                    vec![
                        vec![p(-0.6, 0.85), p(-0.6, 0.1)],
                        vec![p(0.6, 0.85), p(0.6, 0.1)],
                        arc(0.0, 0.1, 0.6, 0.6, PI, 2.0 * PI),
                        vec![p(0.0, 0.9), p(0.0, -0.9)],
                        vec![p(-0.4, -0.55), p(0.4, -0.55)],
                    ],
                ),
                // ♇ Pluto — a ring held in a bowl, over a cross
                Glyph::new(
                    "zodiac:pluto",
                    vec![
                        ring(0.0, 0.5, 0.25),
                        arc(0.0, 0.35, 0.55, 0.6, PI, 2.0 * PI),
                        vec![p(0.0, -0.25), p(0.0, -0.95)],
                        vec![p(-0.35, -0.6), p(0.35, -0.6)],
                    ],
                ),
                // ♁ Earth — a ring quartered by a cross
                Glyph::new(
                    "zodiac:earth",
                    vec![
                        ring(0.0, 0.0, 0.7),
                        vec![p(0.0, 0.7), p(0.0, -0.7)],
                        vec![p(-0.7, 0.0), p(0.7, 0.0)],
                    ],
                ),
                // ⊖ Salt — a ring split by one bar
                Glyph::new(
                    "zodiac:salt",
                    vec![ring(0.0, 0.0, 0.75), vec![p(-0.75, 0.0), p(0.75, 0.0)]],
                ),
            ],
        }
    }

    /// The marks, signs first, then symbols.
    pub fn marks(&self) -> &[Glyph] {
        &self.marks
    }
}

impl Default for ZodiacSigns {
    fn default() -> Self {
        Self::new()
    }
}

impl FigureCollection for ZodiacSigns {
    fn figures(&self) -> Vec<Box<dyn Figure>> {
        self.marks
            .iter()
            .map(|g| Box::new(g.clone()) as Box<dyn Figure>)
            .collect()
    }

    fn get_figure(&self, index: usize) -> Option<Box<dyn Figure>> {
        self.marks
            .get(index)
            .map(|g| Box::new(g.clone()) as Box<dyn Figure>)
    }

    fn count(&self) -> usize {
        self.marks.len()
    }

    fn name(&self) -> &str {
        "zodiac"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::targets::resolve_collection;

    #[test]
    fn twelve_signs_and_twelve_symbols() {
        let z = ZodiacSigns::new();
        assert_eq!(z.count(), 24, "12 signs + 12 symbols");
        let signs = z.marks().iter().filter(|m| {
            matches!(
                m.name.as_str(),
                "zodiac:aries"
                    | "zodiac:taurus"
                    | "zodiac:gemini"
                    | "zodiac:cancer"
                    | "zodiac:leo"
                    | "zodiac:virgo"
                    | "zodiac:libra"
                    | "zodiac:scorpio"
                    | "zodiac:sagittarius"
                    | "zodiac:capricorn"
                    | "zodiac:aquarius"
                    | "zodiac:pisces"
            )
        });
        assert_eq!(signs.count(), 12, "the twelve signs must all be present");
    }

    #[test]
    fn the_three_families_are_three_collections() {
        // The defect this closes: all three names resolved to GeometricForms, so
        // drawing between them drew nothing.
        let names = ["greek", "zodiac", "geometric_forms"];
        let collections: Vec<_> = names
            .iter()
            .map(|n| resolve_collection(n).unwrap_or_else(|| panic!("{n} resolves")))
            .collect();
        for (name, c) in names.iter().zip(&collections) {
            assert_eq!(&c.name(), name, "{name} must be its own collection");
            assert_eq!(c.count(), 24, "{name} must hold 24 figures");
        }

        // and no figure is shared between any two families
        let mut seen = std::collections::HashSet::new();
        for c in &collections {
            for f in c.figures() {
                assert!(
                    seen.insert(f.descriptor()),
                    "two families share a figure: {}",
                    f.descriptor()
                );
            }
        }
        assert_eq!(seen.len(), 72, "three families of 24 distinct figures");
    }

    #[test]
    fn every_mark_is_distinct() {
        let z = ZodiacSigns::new();
        let descriptors: std::collections::HashSet<String> =
            z.figures().iter().map(|f| f.descriptor()).collect();
        assert_eq!(descriptors.len(), 24, "two marks share a descriptor");
    }

    #[test]
    fn no_mark_is_degenerate() {
        let z = ZodiacSigns::new();
        for mark in z.marks() {
            let segments = mark.segments();
            assert!(
                segments.len() >= 2,
                "{} has {} segment(s)",
                mark.name,
                segments.len()
            );
            for s in &segments {
                assert!(s.length() > 1e-6, "{} has a zero-length segment", mark.name);
            }
            let bbox = mark.bounding_box();
            assert!(
                bbox.width() > 0.1 && bbox.height() > 0.1,
                "{} is flat: {}x{}",
                mark.name,
                bbox.width(),
                bbox.height()
            );
        }
    }
}
