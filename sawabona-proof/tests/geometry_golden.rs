//! Golden values of the raw geometry, bit for bit.
//!
//! Every SDK and the engine must produce byte-identical proofs, and a proof is
//! only as stable as the floating-point geometry under it. The GPV quantizes to
//! six decimals before the HMAC, so a change in the last bits of a coordinate
//! can hide behind the quantum in one case and flip a proof in another. These
//! digests pin the geometry BEFORE quantization: the IEEE-754 bit pattern of
//! every coordinate of every tile, every transformed figure, and the serialized
//! form of every transform.
//!
//! They were recorded with nalgebra 0.33.3 (the version the kernel shipped
//! with) and must not move. If one does, the geometry changed: do not update
//! the digest to make the test pass — find what changed it. A deliberate change
//! needs a proof version bump and new KATs.

use sawabona_proof::crypto::sha256_hex;
use sawabona_proof::geometry::{Point2D, Point3D, Segment, Transform};
use sawabona_proof::proof::{
    build_tile, compute_gpv, compute_proof, derive_geo_params, derive_proof_key,
};
use sawabona_proof::targets::sets::resolve_collection;
use serde_json::json;

const COLLECTIONS: [&str; 10] = [
    "geometric_forms",
    "greek",
    "zodiac",
    "basic_shapes",
    "polygons",
    "advanced_shapes",
    "extended_polygons",
    "stars",
    "quadrilaterals",
    "composite_forms",
];

const SECRETS: [(&[u8], &str, u64); 3] = [
    (
        b"golden-bootstrap-secret-0000000000",
        "golden-challenge-a",
        1,
    ),
    (
        b"golden-bootstrap-secret-1111111111",
        "golden-challenge-b",
        0xDEAD_BEEF,
    ),
    (
        b"\x00\x01\x02\x03golden\xfe\xff",
        "c-\u{e9}t\u{e9}-42",
        u64::MAX,
    ),
];

fn operation_lists() -> Vec<Vec<serde_json::Value>> {
    vec![
        vec![],
        vec![json!({"type": "rotate", "angle": 45.0})],
        vec![json!({"type": "rotate", "angle": 137.035999})],
        // No angle: drawn from the seeded RNG.
        vec![json!({"type": "rotate"})],
        vec![json!({"type": "mirror_h"})],
        vec![json!({"type": "mirror_v"})],
        vec![json!({"type": "translate", "dx": 0.3, "dy": -0.7})],
        // No offsets: drawn from the seeded RNG.
        vec![json!({"type": "translate"})],
        vec![
            json!({"type": "rotate", "angle": 33.3}),
            json!({"type": "mirror_h"}),
            json!({"type": "translate", "dx": 1e-9, "dy": 12345.678}),
            json!({"type": "mirror_v"}),
            json!({"type": "rotate"}),
            json!({"type": "translate"}),
        ],
    ]
}

fn transforms() -> Vec<Transform> {
    let mut t = vec![
        Transform::identity(),
        Transform::rotate(0.0),
        Transform::rotate(std::f64::consts::FRAC_PI_3),
        Transform::rotate(-std::f64::consts::E),
        Transform::rotate(1e-12),
        Transform::translate(0.1, -0.2),
        Transform::translate(1e300, -1e-300),
        Transform::scale(2.0, 3.0),
        Transform::scale(0.1, 1.0 / 3.0),
        Transform::mirror_x(),
        Transform::mirror_y(),
        Transform::shear(0.5, 0.0),
        Transform::shear(0.3, -0.7),
    ];
    let chain = Transform::rotate(0.7)
        .compose(&Transform::translate(0.25, -1.5))
        .compose(&Transform::scale(1.1, 0.9))
        .compose(&Transform::shear(0.2, 0.1))
        .compose(&Transform::mirror_y());
    t.push(chain);
    t.push(chain.compose(&chain).compose(&Transform::rotate(-0.7)));
    t
}

#[derive(Default)]
struct Bits(Vec<u8>);

impl Bits {
    fn f(&mut self, v: f64) {
        self.0.extend_from_slice(&v.to_bits().to_le_bytes());
    }
    fn p(&mut self, p: &Point2D) {
        self.f(p.x);
        self.f(p.y);
    }
    fn segs(&mut self, segs: &[Segment]) {
        self.0.extend_from_slice(&(segs.len() as u64).to_le_bytes());
        for s in segs {
            self.p(&s.start);
            self.p(&s.end);
        }
    }
    fn bytes(&mut self, b: &[u8]) {
        self.0.extend_from_slice(&(b.len() as u64).to_le_bytes());
        self.0.extend_from_slice(b);
    }
    fn digest(&self) -> String {
        sha256_hex(&self.0)
    }
}

/// Tiles as the proof builds them: every figure of every collection, under
/// secret-derived parameters, through every operation the engine issues.
fn tiles_digest(name: &str) -> String {
    let collection = resolve_collection(name).expect("collection");
    let mut bits = Bits::default();
    for index in 0..collection.count() {
        let descriptor = collection.get_figure(index).unwrap().descriptor();
        bits.bytes(descriptor.as_bytes());
        for (secret, challenge, seed) in SECRETS {
            let key = derive_proof_key(secret, challenge, &descriptor);
            let params = derive_geo_params(&key, challenge);
            for ops in operation_lists() {
                let tile =
                    build_tile(seed, collection.as_ref(), &ops, index, &params).expect("tile");
                bits.segs(&tile.segments);
                let gpv = compute_gpv(&tile);
                for v in gpv.to_array() {
                    bits.f(v);
                }
                bits.bytes(&compute_proof(&gpv, challenge, &key).expect("proof"));
            }
        }
    }
    bits.digest()
}

/// Every figure through every transform, including the ones the proof does not
/// apply (scale, shear, compose): the figure geometry itself.
fn figures_digest(name: &str) -> String {
    let collection = resolve_collection(name).expect("collection");
    let mut bits = Bits::default();
    for index in 0..collection.count() {
        for t in transforms() {
            let mut figure = collection.get_figure(index).unwrap();
            figure.apply_transform(&t);
            bits.segs(&figure.segments());
            let b = figure.bounding_box();
            bits.f(b.min_x);
            bits.f(b.min_y);
            bits.f(b.max_x);
            bits.f(b.max_y);
            bits.f(figure.area());
            bits.f(figure.perimeter());
        }
    }
    bits.digest()
}

/// The transforms themselves: points through them, and their serde form.
fn transforms_digest() -> String {
    let mut bits = Bits::default();
    let points = [
        Point2D::new(0.0, 0.0),
        Point2D::new(1.0, 0.0),
        Point2D::new(-3.5, 2.25),
        Point2D::new(0.1, 0.2),
        Point2D::new(1e-308, -1e308),
        Point2D::new(123456.789, -0.000987654321),
    ];
    for t in transforms() {
        bits.bytes(serde_json::to_string(&t).unwrap().as_bytes());
        for p in &points {
            bits.p(&t.apply_point(p));
        }
    }
    for p in &points {
        let n = p.to_nalgebra();
        bits.f(n.x);
        bits.f(n.y);
    }
    let n = Point3D::new(0.1, -0.2, 0.3).to_nalgebra();
    bits.f(n.x);
    bits.f(n.y);
    bits.f(n.z);
    bits.digest()
}

const EXPECTED_TILES: [(&str, &str); 10] = [
    (
        "geometric_forms",
        "6024bcd104281657b3028eb9d82fd08f9491c02d8c7a098fc6cad4d8fb97a943",
    ),
    (
        "greek",
        "5cb8bc00e93e1d460b2fa8012d9a73436140416dacc22086b9159386e183de55",
    ),
    (
        "zodiac",
        "faeeca96f6a4e9fec5bf01051d11ef4fcb325c1377d75801f5374e1add952ea0",
    ),
    (
        "basic_shapes",
        "e1d45e04fa97c9797e57ba6d5ea14dc528111cf4963c3ae6a647aa8564b53aec",
    ),
    (
        "polygons",
        "309f7ea5fdcfa4ce3ba424d80efe6d44972e7cf5b8d39bff3072559c3c2197f7",
    ),
    (
        "advanced_shapes",
        "8bd21978917bb7c12ad03e941ce1cd394d0dc3551d91aa7fb850d1e2c7786b6c",
    ),
    (
        "extended_polygons",
        "4fe7becceac35981c9a815d45005ff88fe5dc34f2f2b75de3eb16c549bd51b74",
    ),
    (
        "stars",
        "8786654d4a392ae08b25c9f2814ad7703813209f5bfc9f6909015d629afed9aa",
    ),
    (
        "quadrilaterals",
        "60b18cd2418ea42c8757119a7739698f2179895e1eee742fb2ba5952b4f7b22c",
    ),
    (
        "composite_forms",
        "845c558ae967cfd7e2acd2efd723822655026f1e46edb5795b74b36e140e317c",
    ),
];

const EXPECTED_FIGURES: [(&str, &str); 10] = [
    (
        "geometric_forms",
        "8285630588019bc79a551c17405fe2a61d0a188cfa37152696c338daa626f1a5",
    ),
    (
        "greek",
        "b6817eae39a2f1fdbe3b1c87cb9f0046bd67c53b4ace8e0866785aef813b9df0",
    ),
    (
        "zodiac",
        "c741df1c9cd8c2a9b9b135918eb1d4f9ae6255e3a849c26c5ee793dbd185c5c9",
    ),
    (
        "basic_shapes",
        "85346ae0f61363c91569a148073fc668a9b07ad7908f0b0734a48b8f787a1c03",
    ),
    (
        "polygons",
        "5b6457591d9a3859d44cd0c82290ee3ce7c3c564fca93b53efd36bf96ac2a6b1",
    ),
    (
        "advanced_shapes",
        "a374d1c699c99f9503c8bb5c5b544f7cddf7959495f9b8891cd95e004c5ac820",
    ),
    (
        "extended_polygons",
        "881b6bbca1cbe7a16c0f98011c62f5af929bd4559e34189e1082f4eebfd2bf3d",
    ),
    (
        "stars",
        "9b3308fa85776c1ac8f1a7fabee7f7358a488500c74e190141dc7fa36ac083a3",
    ),
    (
        "quadrilaterals",
        "c5598c353e05cefe55521accb4fb62ef1e80c71dda4e82a069042643c3605770",
    ),
    (
        "composite_forms",
        "e346b44bfd74744b7e6f191121da8950972889d40b9a6c1c61bc92d817b9df72",
    ),
];

const EXPECTED_TRANSFORMS: &str =
    "b4814d8d47b73ac9b31c46d72da473eacd23d29b816d5e286fdd8bae3c030cd8";

/// A serialized transform, spelled out: nalgebra writes a `Matrix3` as its nine
/// entries in column-major order. A change here changes any stored or
/// transmitted `Transform`.
#[test]
fn transform_serde_form_is_pinned() {
    let t = Transform::translate(2.0, -3.0).compose(&Transform::scale(4.0, 5.0));
    assert_eq!(
        serde_json::to_string(&t).unwrap(),
        r#"{"matrix":[4.0,0.0,0.0,0.0,5.0,0.0,2.0,-3.0,1.0]}"#
    );
    let back: Transform = serde_json::from_str(&serde_json::to_string(&t).unwrap()).unwrap();
    assert_eq!(back, t);
}

#[test]
fn transforms_are_bit_identical() {
    let got = transforms_digest();
    println!("transforms {got}");
    assert_eq!(got, EXPECTED_TRANSFORMS, "transform geometry drifted");
}

#[test]
fn tiles_are_bit_identical() {
    let mut failures = Vec::new();
    for (name, expected) in EXPECTED_TILES {
        assert!(COLLECTIONS.contains(&name));
        let got = tiles_digest(name);
        println!("tiles {name} {got}");
        if got != expected {
            failures.push(name);
        }
    }
    assert!(
        failures.is_empty(),
        "tile geometry drifted for {failures:?}"
    );
}

#[test]
fn figures_are_bit_identical() {
    let mut failures = Vec::new();
    for (name, expected) in EXPECTED_FIGURES {
        let got = figures_digest(name);
        println!("figures {name} {got}");
        if got != expected {
            failures.push(name);
        }
    }
    assert!(
        failures.is_empty(),
        "figure geometry drifted for {failures:?}"
    );
}
