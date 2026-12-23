//! Greek alphabet — the 24 letters as geometric figures.
//!
//! This collection is what `greek` resolved to in name only. Until now the name
//! was an alias onto `GeometricForms`, so a challenge that said `greek` drew the
//! same 24 shapes as one that said `geometric_forms`, and the protocol's three
//! target families were one family under three labels.
//!
//! Each letter is drawn in its **uppercase** form on a common box — baseline
//! `y = -1`, cap height `y = 1`, sides at `x = ±0.6` — so the family is
//! consistent in scale and every figure carries comparable extent. Uppercase
//! because the shapes are angular: a lowercase alphabet leans on curves that a
//! polyline can only sample, and sampling adds vertices that say nothing about
//! which letter it is.
//!
//! The count is 24, matching `geometric_forms`. That is not decoration: the
//! figure is chosen by index over the collection, so a family with fewer figures
//! makes the challenge easier. Any family added to the draw must hold 24.

use serde::{Deserialize, Serialize};

use super::FigureCollection;
use crate::geometry::figures::{Figure, Glyph};
use crate::geometry::primitives::Point2D;

/// Left, right, top, bottom of the common letter box.
const L: f64 = -0.6;
const R: f64 = 0.6;
const T: f64 = 1.0;
const B: f64 = -1.0;

fn p(x: f64, y: f64) -> Point2D {
    Point2D::new(x, y)
}

/// The 24 letters of the Greek alphabet, in alphabet order.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GreekLetters {
    letters: Vec<Glyph>,
}

impl GreekLetters {
    pub fn new() -> Self {
        GreekLetters {
            letters: vec![
                // Α — two legs and a crossbar
                Glyph::new(
                    "greek:alpha",
                    vec![
                        vec![p(L, B), p(0.0, T), p(R, B)],
                        vec![p(-0.3, -0.1), p(0.3, -0.1)],
                    ],
                ),
                // Β — stem with two bowls
                Glyph::new(
                    "greek:beta",
                    vec![
                        vec![p(L, B), p(L, T)],
                        vec![p(L, T), p(0.3, T), p(R, 0.7), p(0.3, 0.1), p(L, 0.1)],
                        vec![p(L, 0.1), p(0.35, 0.1), p(R, -0.5), p(0.35, B), p(L, B)],
                    ],
                ),
                // Γ — one corner
                Glyph::new("greek:gamma", vec![vec![p(L, B), p(L, T), p(R, T)]]),
                // Δ — closed triangle
                Glyph::new(
                    "greek:delta",
                    vec![vec![p(L, B), p(0.0, T), p(R, B), p(L, B)]],
                ),
                // Ε — three bars on a stem
                Glyph::new(
                    "greek:epsilon",
                    vec![
                        vec![p(L, B), p(L, T)],
                        vec![p(L, T), p(R, T)],
                        vec![p(L, 0.0), p(0.3, 0.0)],
                        vec![p(L, B), p(R, B)],
                    ],
                ),
                // Ζ — top bar, diagonal, bottom bar
                Glyph::new("greek:zeta", vec![vec![p(L, T), p(R, T), p(L, B), p(R, B)]]),
                // Η — two stems and a crossbar
                Glyph::new(
                    "greek:eta",
                    vec![
                        vec![p(L, B), p(L, T)],
                        vec![p(R, B), p(R, T)],
                        vec![p(L, 0.0), p(R, 0.0)],
                    ],
                ),
                // Θ — ring with a crossbar
                Glyph::new(
                    "greek:theta",
                    vec![
                        Glyph::ellipse_stroke(p(0.0, 0.0), 0.5, 1.0, 12),
                        vec![p(-0.25, 0.0), p(0.25, 0.0)],
                    ],
                ),
                // Ι — stem with serifs
                Glyph::new(
                    "greek:iota",
                    vec![
                        vec![p(-0.3, T), p(0.3, T)],
                        vec![p(0.0, T), p(0.0, B)],
                        vec![p(-0.3, B), p(0.3, B)],
                    ],
                ),
                // Κ — stem and two arms
                Glyph::new(
                    "greek:kappa",
                    vec![vec![p(L, B), p(L, T)], vec![p(R, T), p(L, 0.0), p(R, B)]],
                ),
                // Λ — two legs, no crossbar
                Glyph::new("greek:lambda", vec![vec![p(L, B), p(0.0, T), p(R, B)]]),
                // Μ — four strokes in one path
                Glyph::new(
                    "greek:mu",
                    vec![vec![p(L, B), p(L, T), p(0.0, 0.0), p(R, T), p(R, B)]],
                ),
                // Ν — stem, diagonal, stem
                Glyph::new("greek:nu", vec![vec![p(L, B), p(L, T), p(R, B), p(R, T)]]),
                // Ξ — three separated bars
                Glyph::new(
                    "greek:xi",
                    vec![
                        vec![p(L, T), p(R, T)],
                        vec![p(-0.45, 0.0), p(0.45, 0.0)],
                        vec![p(L, B), p(R, B)],
                    ],
                ),
                // Ο — a ring
                Glyph::new(
                    "greek:omicron",
                    vec![Glyph::ellipse_stroke(p(0.0, 0.0), 0.55, 1.0, 12)],
                ),
                // Π — two stems under a bar
                Glyph::new("greek:pi", vec![vec![p(L, B), p(L, T), p(R, T), p(R, B)]]),
                // Ρ — stem with one bowl
                Glyph::new(
                    "greek:rho",
                    vec![
                        vec![p(L, B), p(L, T)],
                        vec![p(L, T), p(0.3, T), p(R, 0.6), p(0.3, 0.2), p(L, 0.2)],
                    ],
                ),
                // Σ — the angular sigma
                Glyph::new(
                    "greek:sigma",
                    vec![vec![p(R, T), p(L, T), p(0.1, 0.0), p(L, B), p(R, B)]],
                ),
                // Τ — bar and stem
                Glyph::new(
                    "greek:tau",
                    vec![vec![p(L, T), p(R, T)], vec![p(0.0, T), p(0.0, B)]],
                ),
                // Υ — fork over a stem
                Glyph::new(
                    "greek:upsilon",
                    vec![
                        vec![p(L, T), p(0.0, 0.0), p(R, T)],
                        vec![p(0.0, 0.0), p(0.0, B)],
                    ],
                ),
                // Φ — stem through a ring
                Glyph::new(
                    "greek:phi",
                    vec![
                        vec![p(0.0, T), p(0.0, B)],
                        Glyph::ellipse_stroke(p(0.0, 0.0), 0.5, 0.6, 12),
                    ],
                ),
                // Χ — two diagonals
                Glyph::new(
                    "greek:chi",
                    vec![vec![p(L, T), p(R, B)], vec![p(R, T), p(L, B)]],
                ),
                // Ψ — trident on a stem
                Glyph::new(
                    "greek:psi",
                    vec![
                        vec![p(0.0, T), p(0.0, B)],
                        vec![p(L, T), p(L, 0.0), p(R, 0.0), p(R, T)],
                    ],
                ),
                // Ω — the horseshoe
                Glyph::new(
                    "greek:omega",
                    vec![vec![
                        p(L, B),
                        p(-0.3, B),
                        p(-0.3, -0.6),
                        p(-0.55, -0.1),
                        p(-0.5, 0.6),
                        p(0.0, T),
                        p(0.5, 0.6),
                        p(0.55, -0.1),
                        p(0.3, -0.6),
                        p(0.3, B),
                        p(R, B),
                    ]],
                ),
            ],
        }
    }

    /// The letters, in alphabet order.
    pub fn letters(&self) -> &[Glyph] {
        &self.letters
    }
}

impl Default for GreekLetters {
    fn default() -> Self {
        Self::new()
    }
}

impl FigureCollection for GreekLetters {
    fn figures(&self) -> Vec<Box<dyn Figure>> {
        self.letters
            .iter()
            .map(|g| Box::new(g.clone()) as Box<dyn Figure>)
            .collect()
    }

    fn get_figure(&self, index: usize) -> Option<Box<dyn Figure>> {
        self.letters
            .get(index)
            .map(|g| Box::new(g.clone()) as Box<dyn Figure>)
    }

    fn count(&self) -> usize {
        self.letters.len()
    }

    fn name(&self) -> &str {
        "greek"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::targets::resolve_collection;

    #[test]
    fn the_alphabet_has_twenty_four_letters() {
        let greek = GreekLetters::new();
        assert_eq!(greek.count(), 24, "the Greek alphabet has 24 letters");
    }

    #[test]
    fn it_matches_the_cardinality_of_the_other_drawn_family() {
        // The figure is chosen by index over the collection. A family that holds
        // fewer figures makes the challenge easier, so a family joining the draw
        // must match.
        let greek = resolve_collection("greek").expect("greek resolves");
        let forms = resolve_collection("geometric_forms").expect("geometric_forms resolves");
        assert_eq!(greek.count(), forms.count());
    }

    #[test]
    fn greek_is_no_longer_an_alias_of_geometric_forms() {
        // This is the defect this collection exists to close: the two names used
        // to resolve to one collection, so a draw between them drew nothing.
        let greek = resolve_collection("greek").unwrap();
        let forms = resolve_collection("geometric_forms").unwrap();
        assert_eq!(greek.name(), "greek");
        assert_ne!(greek.name(), forms.name());

        let greek_descriptors: Vec<String> =
            greek.figures().iter().map(|f| f.descriptor()).collect();
        let form_descriptors: Vec<String> =
            forms.figures().iter().map(|f| f.descriptor()).collect();
        assert!(
            greek_descriptors
                .iter()
                .all(|d| !form_descriptors.contains(d)),
            "a Greek letter shares a descriptor with a geometric form"
        );
    }

    #[test]
    fn every_letter_is_distinct() {
        let greek = GreekLetters::new();
        let descriptors: std::collections::HashSet<String> =
            greek.figures().iter().map(|f| f.descriptor()).collect();
        assert_eq!(
            descriptors.len(),
            24,
            "two letters share a descriptor, so the proof cannot tell them apart"
        );
    }

    #[test]
    fn no_letter_is_degenerate() {
        let greek = GreekLetters::new();
        for (i, letter) in greek.letters().iter().enumerate() {
            let segments = letter.segments();
            assert!(
                segments.len() >= 2,
                "letter {i} ({}) has {} segment(s)",
                letter.name,
                segments.len()
            );
            for s in &segments {
                assert!(
                    s.length() > 1e-6,
                    "letter {} has a zero-length segment",
                    letter.name
                );
            }
            let bbox = letter.bounding_box();
            assert!(
                bbox.width() > 0.1 && bbox.height() > 0.1,
                "letter {} is flat: {}x{}",
                letter.name,
                bbox.width(),
                bbox.height()
            );
        }
    }

    #[test]
    fn strokes_are_never_welded_together() {
        // A glyph's strokes are separate pen strokes. If `segments` joined the
        // end of one to the start of the next, alpha's crossbar would run back
        // into its left leg and the figure would not be the letter.
        let greek = GreekLetters::new();
        let alpha = &greek.letters()[0];
        assert_eq!(alpha.name, "greek:alpha");
        assert_eq!(alpha.strokes.len(), 2);
        // 3 points + 2 points = 2 + 1 = 3 segments, not 4.
        assert_eq!(alpha.segments().len(), 3);
    }

    #[test]
    fn every_letter_is_named_and_ordered() {
        let expected = [
            "alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta", "theta", "iota", "kappa",
            "lambda", "mu", "nu", "xi", "omicron", "pi", "rho", "sigma", "tau", "upsilon", "phi",
            "chi", "psi", "omega",
        ];
        let greek = GreekLetters::new();
        for (letter, name) in greek.letters().iter().zip(expected) {
            assert_eq!(letter.name, format!("greek:{name}"));
        }
    }
}
