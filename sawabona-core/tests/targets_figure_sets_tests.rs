//! Tests for geometric figure sets (7 sub-collections + unified GeometricForms, 24 total figures)

use sawabona_core::geometry::figures::Figure;
use sawabona_core::targets::sets::{
    AdvancedShapes, BasicShapes, CompositeForms, ExtendedPolygons, FigureCollection,
    GeometricForms, Polygons, Quadrilaterals, Stars,
};

#[test]
fn test_basic_shapes_creation() {
    let shapes = BasicShapes::new();
    assert_eq!(shapes.all_shapes().len(), 4);
}

#[test]
fn test_basic_shapes_with_dimensions() {
    let shapes = BasicShapes::with_dimensions(2.0, 3.0, 4.0, 2.0);
    assert_eq!(shapes.all_shapes().len(), 4);
}

#[test]
fn test_basic_shapes_default() {
    let shapes = BasicShapes::default();
    assert_eq!(shapes.all_shapes().len(), 4);
}

#[test]
fn test_basic_shapes_circle_area() {
    let shapes = BasicShapes::new();
    let circle_area = shapes.circle.area();
    assert!(circle_area > 0.0);
}

#[test]
fn test_basic_shapes_square_area() {
    let shapes = BasicShapes::new();
    let square_area = shapes.square.area();
    assert!(square_area > 0.0);
}

#[test]
fn test_polygons_creation() {
    let polygons = Polygons::new();
    assert_eq!(polygons.all_polygons().len(), 3);
}

#[test]
fn test_polygons_with_radius() {
    let polygons = Polygons::with_radius(2.5);
    assert_eq!(polygons.all_polygons().len(), 3);
}

#[test]
fn test_polygons_default() {
    let polygons = Polygons::default();
    assert_eq!(polygons.all_polygons().len(), 3);
}

#[test]
fn test_polygons_pentagon_area() {
    let polygons = Polygons::new();
    let pentagon_area = polygons.pentagon.area();
    assert!(pentagon_area > 0.0);
}

#[test]
fn test_polygons_hexagon_area() {
    let polygons = Polygons::new();
    let hexagon_area = polygons.hexagon.area();
    assert!(hexagon_area > 0.0);
}

#[test]
fn test_polygons_octagon_area() {
    let polygons = Polygons::new();
    let octagon_area = polygons.octagon.area();
    assert!(octagon_area > 0.0);
}

#[test]
fn test_advanced_shapes_creation() {
    let shapes = AdvancedShapes::new();
    assert_eq!(shapes.all_shapes().len(), 3);
}

#[test]
fn test_advanced_shapes_with_dimensions() {
    let shapes = AdvancedShapes::with_dimensions(3.0, 1.5, 1.5, 3.0, 4.0, 0.8);
    assert_eq!(shapes.all_shapes().len(), 3);
}

#[test]
fn test_advanced_shapes_default() {
    let shapes = AdvancedShapes::default();
    assert_eq!(shapes.all_shapes().len(), 3);
}

#[test]
fn test_advanced_shapes_ellipse_areas() {
    let shapes = AdvancedShapes::new();
    let h_area = shapes.ellipse_horizontal.area();
    let v_area = shapes.ellipse_vertical.area();
    let n_area = shapes.ellipse_narrow.area();

    assert!(h_area > 0.0);
    assert!(v_area > 0.0);
    assert!(n_area > 0.0);
}

// ============================================================
// ExtendedPolygons (4 figures: heptagon, nonagon, decagon, dodecagon)
// ============================================================

#[test]
fn test_extended_polygons_creation() {
    let polys = ExtendedPolygons::new();
    assert_eq!(polys.count(), 4);
    assert_eq!(polys.figures().len(), 4);
}

#[test]
fn test_extended_polygons_with_radius() {
    let polys = ExtendedPolygons::with_radius(3.0);
    assert_eq!(polys.count(), 4);
}

#[test]
fn test_extended_polygons_default() {
    let polys = ExtendedPolygons::default();
    assert_eq!(polys.count(), 4);
}

#[test]
fn test_extended_polygons_name() {
    let polys = ExtendedPolygons::new();
    assert_eq!(polys.name(), "extended_polygons");
}

#[test]
fn test_extended_polygons_areas_positive() {
    let polys = ExtendedPolygons::new();
    assert!(polys.heptagon.area() > 0.0, "heptagon area");
    assert!(polys.nonagon.area() > 0.0, "nonagon area");
    assert!(polys.decagon.area() > 0.0, "decagon area");
    assert!(polys.dodecagon.area() > 0.0, "dodecagon area");
}

#[test]
fn test_extended_polygons_get_figure() {
    let polys = ExtendedPolygons::new();
    assert!(polys.get_figure(0).is_some());
    assert!(polys.get_figure(3).is_some());
    assert!(polys.get_figure(4).is_none());
}

// ============================================================
// Stars (3 figures: 5-pointed, 6-pointed, 8-pointed)
// ============================================================

#[test]
fn test_stars_creation() {
    let stars = Stars::new();
    assert_eq!(stars.count(), 3);
    assert_eq!(stars.figures().len(), 3);
}

#[test]
fn test_stars_with_radius() {
    let stars = Stars::with_radius(4.0);
    assert_eq!(stars.count(), 3);
}

#[test]
fn test_stars_default() {
    let stars = Stars::default();
    assert_eq!(stars.count(), 3);
}

#[test]
fn test_stars_name() {
    let stars = Stars::new();
    assert_eq!(stars.name(), "stars");
}

#[test]
fn test_stars_areas_positive() {
    let stars = Stars::new();
    assert!(stars.star5.area() > 0.0, "star5 area");
    assert!(stars.star6.area() > 0.0, "star6 area");
    assert!(stars.star8.area() > 0.0, "star8 area");
}

#[test]
fn test_stars_get_figure() {
    let stars = Stars::new();
    assert!(stars.get_figure(0).is_some());
    assert!(stars.get_figure(2).is_some());
    assert!(stars.get_figure(3).is_none());
}

// ============================================================
// Quadrilaterals (3 figures: rhombus, trapezoid, parallelogram)
// ============================================================

#[test]
fn test_quadrilaterals_creation() {
    let quads = Quadrilaterals::new();
    assert_eq!(quads.count(), 3);
    assert_eq!(quads.figures().len(), 3);
}

#[test]
fn test_quadrilaterals_default() {
    let quads = Quadrilaterals::default();
    assert_eq!(quads.count(), 3);
}

#[test]
fn test_quadrilaterals_name() {
    let quads = Quadrilaterals::new();
    assert_eq!(quads.name(), "quadrilaterals");
}

#[test]
fn test_quadrilaterals_areas_positive() {
    let quads = Quadrilaterals::new();
    assert!(quads.rhombus.area() > 0.0, "rhombus area");
    assert!(quads.trapezoid.area() > 0.0, "trapezoid area");
    assert!(quads.parallelogram.area() > 0.0, "parallelogram area");
}

#[test]
fn test_quadrilaterals_get_figure() {
    let quads = Quadrilaterals::new();
    assert!(quads.get_figure(0).is_some());
    assert!(quads.get_figure(2).is_some());
    assert!(quads.get_figure(3).is_none());
}

// ============================================================
// CompositeForms (4 figures: cross, arrow, wide ellipse, tilted ellipse)
// ============================================================

#[test]
fn test_composite_forms_creation() {
    let forms = CompositeForms::new();
    assert_eq!(forms.count(), 4);
    assert_eq!(forms.figures().len(), 4);
}

#[test]
fn test_composite_forms_default() {
    let forms = CompositeForms::default();
    assert_eq!(forms.count(), 4);
}

#[test]
fn test_composite_forms_name() {
    let forms = CompositeForms::new();
    assert_eq!(forms.name(), "composite_forms");
}

#[test]
fn test_composite_forms_areas_positive() {
    let forms = CompositeForms::new();
    assert!(forms.cross.area() > 0.0, "cross area");
    assert!(forms.arrow.area() > 0.0, "arrow area");
    assert!(forms.ellipse_wide.area() > 0.0, "wide ellipse area");
    assert!(forms.ellipse_tilted.area() > 0.0, "tilted ellipse area");
}

#[test]
fn test_composite_forms_get_figure() {
    let forms = CompositeForms::new();
    assert!(forms.get_figure(0).is_some());
    assert!(forms.get_figure(3).is_some());
    assert!(forms.get_figure(4).is_none());
}

// ============================================================
// Cross-collection: all 7 sets = 24 figures total
// ============================================================

#[test]
fn test_all_seven_collections_total_24_figures() {
    let total: usize = [
        BasicShapes::new().count(),
        Polygons::new().count(),
        AdvancedShapes::new().count(),
        ExtendedPolygons::new().count(),
        Stars::new().count(),
        Quadrilaterals::new().count(),
        CompositeForms::new().count(),
    ]
    .iter()
    .sum();

    assert_eq!(
        total, 24,
        "7 collections should total 24 figures (matching Greek alphabet cardinality)"
    );
}

#[test]
fn test_all_figures_have_positive_area() {
    let collections: Vec<Box<dyn FigureCollection>> = vec![
        Box::new(BasicShapes::new()),
        Box::new(Polygons::new()),
        Box::new(AdvancedShapes::new()),
        Box::new(ExtendedPolygons::new()),
        Box::new(Stars::new()),
        Box::new(Quadrilaterals::new()),
        Box::new(CompositeForms::new()),
    ];

    for coll in &collections {
        for fig in coll.figures() {
            assert!(
                fig.area() > 0.0,
                "Figure in '{}' has non-positive area: {}",
                coll.name(),
                fig.area()
            );
        }
    }
}

#[test]
fn test_all_collection_names_unique() {
    let bs = BasicShapes::new();
    let pg = Polygons::new();
    let adv = AdvancedShapes::new();
    let ext = ExtendedPolygons::new();
    let st = Stars::new();
    let qu = Quadrilaterals::new();
    let cf = CompositeForms::new();

    let names: Vec<&str> = vec![
        bs.name(),
        pg.name(),
        adv.name(),
        ext.name(),
        st.name(),
        qu.name(),
        cf.name(),
    ];
    let mut deduped = names.clone();
    deduped.sort();
    deduped.dedup();
    assert_eq!(
        names.len(),
        deduped.len(),
        "Collection names must be unique"
    );
}

// ============================================================
// GeometricForms — unified set of all 24 figures
// ============================================================

#[test]
fn test_geometric_forms_has_24_figures() {
    let gf = GeometricForms::new();
    assert_eq!(gf.count(), 24);
    assert_eq!(gf.figures().len(), 24);
}

#[test]
fn test_geometric_forms_name() {
    let gf = GeometricForms::new();
    assert_eq!(gf.name(), "geometric_forms");
}

#[test]
fn test_geometric_forms_default() {
    let gf = GeometricForms::default();
    assert_eq!(gf.count(), 24);
}

#[test]
fn test_geometric_forms_all_areas_positive() {
    let gf = GeometricForms::new();
    for (i, fig) in gf.figures().iter().enumerate() {
        assert!(
            fig.area() > 0.0,
            "Figure at index {} has non-positive area: {}",
            i,
            fig.area()
        );
    }
}

#[test]
fn test_geometric_forms_get_figure_bounds() {
    let gf = GeometricForms::new();
    // Valid indices 0..23
    for i in 0..24 {
        assert!(gf.get_figure(i).is_some(), "Index {} should exist", i);
    }
    // Out of bounds
    assert!(gf.get_figure(24).is_none());
    assert!(gf.get_figure(100).is_none());
}

#[test]
fn test_geometric_forms_matches_subcollection_total() {
    let gf = GeometricForms::new();
    let subcollection_total = gf.basic_shapes.count()
        + gf.polygons.count()
        + gf.advanced_shapes.count()
        + gf.extended_polygons.count()
        + gf.stars.count()
        + gf.quadrilaterals.count()
        + gf.composite_forms.count();

    assert_eq!(gf.count(), subcollection_total);
    assert_eq!(subcollection_total, 24);
}

#[test]
fn test_geometric_forms_matches_greek_and_zodiac_cardinality() {
    // Greek = 24, Zodiac = 24, GeometricForms = 24
    let gf = GeometricForms::new();
    assert_eq!(
        gf.count(),
        24,
        "GeometricForms must have 24 figures like Greek and Zodiac"
    );
}
