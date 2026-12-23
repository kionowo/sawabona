//! GPV (Geometric Proof Vector) integration tests with real database
//!
//! Tests the full dual-proof verification flow:
//!   1. Create product with `require_gpv = true` in real DB
//!   2. Create a license for that product
//!   3. Generate a challenge (engine)
//!   4. Build the tile, compute GPV, compute both HMAC and GPV proofs
//!   5. Verify both proofs pass (simulating the handler logic)
//!
//! Requires a running PostgreSQL instance (see DevContainer `db` service).

mod common;

use common::db::TestDatabase;
use common::fixtures::*;
use sawabona_core::challenge::{ChallengeConfig, ChallengeEngine};
use sawabona_core::crypto::kdf::derive_key;
use sawabona_core::db::ProductRepository;
use sawabona_core::proof::{
    build_tile, compute_gpv, compute_proof, derive_figure_index, derive_geo_params,
    derive_proof_key, figure_descriptor, verify_proof,
};
use sawabona_core::targets::resolve_collection;
use serial_test::serial;

/// Production code-hash component of the GPV key-derivation `info` string.
///
/// The runtime client and server both derive their bootstrap secret over
/// `device_hash:sha256_hex("geometric_proof_core"):challenge_id` (see
/// `sawabona-client`/`sawabona-api` and the engine-level tests). Using the real
/// value here — instead of an ad-hoc `"code_hash_placeholder"` / `"code_hash"`
/// literal — makes these DB integration tests exercise the exact production
/// derivation contract, so a drift between the shipped client/server KDF input
/// and the tests surfaces as a failure rather than passing on a shared stub.
fn runtime_code_hash() -> String {
    sawabona_core::crypto::sha256_hex(b"geometric_proof_core")
}

/// Helper: build a default ChallengeConfig that uses "greek" target set
fn test_challenge_config() -> ChallengeConfig {
    serde_json::from_value(serde_json::json!({
        "version": "1.0",
        "challenge_type": "geometric",
        "target_set": "greek",
        "parameters": {
            "seed_range": [1, 999999],
            "ttl_seconds": 300,
            "min_ops": 1,
            "max_ops": 3
        },
        "operations": [
            {
                "type": "rotate",
                "weight": 3,
                "enabled": true,
                "params": { "angles": [90, 180, 270] }
            },
            {
                "type": "mirror_h",
                "weight": 1,
                "enabled": true,
                "params": {}
            }
        ]
    }))
    .expect("Failed to parse test challenge config")
}

/// Compute the canonical GPV proof for a challenge given a bootstrap secret —
/// select the figure, fold its descriptor into the proof key, derive the seeded
/// geometry, build the single-figure tile, and sign the canonical GPV. Mirrors
/// the runtime in `sawabona-api/src/handlers/gpv.rs`.
fn gpv_proof_for(bootstrap: &[u8], challenge: &sawabona_core::challenge::Challenge) -> Vec<u8> {
    // Derived from the secret, exactly as the runtime does — the challenge
    // does not carry a family.
    let target_set = sawabona_core::proof::derive_target_set(bootstrap, &challenge.id);
    let collection = resolve_collection(target_set).expect("resolve target set");
    let idx = derive_figure_index(bootstrap, &challenge.id, collection.count());
    let desc = figure_descriptor(collection.as_ref(), idx).expect("descriptor");
    let key = derive_proof_key(bootstrap, &challenge.id, &desc);
    let geo = derive_geo_params(&key, &challenge.id);
    let tile = build_tile(
        challenge.seed,
        collection.as_ref(),
        &challenge.operations,
        idx,
        &geo,
    )
    .expect("build seeded tile");
    compute_proof(&compute_gpv(&tile), &challenge.id, &key).expect("compute GPV proof")
}

/// Verify a canonical GPV proof for a challenge under a bootstrap secret.
fn gpv_verify(
    bootstrap: &[u8],
    challenge: &sawabona_core::challenge::Challenge,
    proof: &[u8],
) -> bool {
    // Derived from the secret, exactly as the runtime does — the challenge
    // does not carry a family.
    let target_set = sawabona_core::proof::derive_target_set(bootstrap, &challenge.id);
    let collection = resolve_collection(target_set).expect("resolve target set");
    let idx = derive_figure_index(bootstrap, &challenge.id, collection.count());
    let desc = figure_descriptor(collection.as_ref(), idx).expect("descriptor");
    let key = derive_proof_key(bootstrap, &challenge.id, &desc);
    let geo = derive_geo_params(&key, &challenge.id);
    let tile = build_tile(
        challenge.seed,
        collection.as_ref(),
        &challenge.operations,
        idx,
        &geo,
    )
    .expect("rebuild seeded tile");
    verify_proof(&compute_gpv(&tile), &challenge.id, &key, proof).expect("verify GPV proof")
}

/// Full dual-proof flow: product with require_gpv=true stored in real DB.
/// Generate challenge, compute HMAC + GPV proofs, verify both.
#[tokio::test]
#[serial]
async fn test_gpv_dual_proof_with_real_db() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    // 1. Insert product with require_gpv = true
    let mut product = create_test_product();
    product.require_gpv = true;
    product.slug = "gpv-test-product".to_string();

    sqlx::query(
        "INSERT INTO products (id, name, description, slug, key_slug, is_active, version, require_gpv, created_at, updated_at)
         VALUES ($1, $2, $3, $4, LEFT($4, 16), $5, $6, $7, $8, $9)",
    )
    .bind(product.id)
    .bind(&product.name)
    .bind(&product.description)
    .bind(&product.slug)
    .bind(product.is_active)
    .bind(&product.version)
    .bind(product.require_gpv)
    .bind(product.created_at)
    .bind(product.updated_at)
    .execute(&pool)
    .await
    .expect("Failed to insert GPV product");

    // 2. Verify product was stored with require_gpv = true
    let fetched = ProductRepository::get_by_slug(&pool, &product.slug)
        .await
        .expect("DB error fetching product")
        .expect("Product not found by slug");

    assert!(
        fetched.require_gpv,
        "Product should have require_gpv=true in DB"
    );

    // 3. Insert license for this product
    let license = insert_test_license_active(&pool, product.id)
        .await
        .expect("Failed to insert license");

    // 4. Generate challenge
    let config = test_challenge_config();
    let engine = ChallengeEngine::new(config).expect("Failed to create engine");
    let mut challenge = engine
        .generate_challenge()
        .expect("Failed to generate challenge");
    challenge.bound_license_key = Some(license.key.clone());
    challenge.bound_product_slug = Some(product.slug.clone());
    challenge.require_gpv = fetched.require_gpv;

    // 5. Derive client secret (same as handler would)
    let info = format!(
        "{}:{}:{}",
        challenge.bound_device_hash.as_deref().unwrap_or("none"),
        runtime_code_hash(),
        challenge.id
    );
    let client_secret =
        derive_key(license.key.as_bytes(), info.as_bytes(), 32).expect("Failed to derive key");

    // 6. Compute HMAC proof (operations-based, existing flow)
    let ops_json = serde_json::to_string(&challenge.operations).unwrap();
    let hmac_proof = {
        use hmac::{Hmac, KeyInit, Mac};
        use sha2::Sha256;
        type HmacSha256 = Hmac<Sha256>;
        let mut mac = HmacSha256::new_from_slice(&client_secret).expect("Invalid HMAC key");
        mac.update(challenge.id.as_bytes());
        mac.update(ops_json.as_bytes());
        mac.finalize().into_bytes().to_vec()
    };

    // 7. Compute GPV proof via the canonical seeded single-figure path.
    let gpv_proof = gpv_proof_for(&client_secret, &challenge);

    // 8. Verify HMAC proof (server side)
    let hmac_valid = {
        use hmac::{Hmac, KeyInit, Mac};
        use sha2::Sha256;
        type HmacSha256 = Hmac<Sha256>;
        let mut mac = HmacSha256::new_from_slice(&client_secret).expect("Invalid HMAC key");
        mac.update(challenge.id.as_bytes());
        mac.update(ops_json.as_bytes());
        mac.verify_slice(&hmac_proof).is_ok()
    };
    assert!(hmac_valid, "HMAC proof should verify");

    // 9. Verify GPV proof (server side) — server re-derives the same seeded path.
    let gpv_valid = gpv_verify(&client_secret, &challenge, &gpv_proof);
    assert!(gpv_valid, "GPV proof should verify");

    db.teardown().await;
}

/// Product with require_gpv=false: GPV proof should not be required.
/// Only HMAC proof is verified.
#[tokio::test]
#[serial]
async fn test_hmac_only_product_in_db() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    // Insert product with require_gpv = false (default)
    let product = insert_test_product(&pool)
        .await
        .expect("Failed to insert product");

    // Verify require_gpv is false
    let fetched = ProductRepository::get_by_slug(&pool, &product.slug)
        .await
        .expect("DB error")
        .expect("Product not found");
    assert!(
        !fetched.require_gpv,
        "Default product should NOT require GPV"
    );

    // Insert license
    let license = insert_test_license_active(&pool, product.id)
        .await
        .expect("Failed to insert license");

    // Generate challenge — require_gpv should be false
    let config = test_challenge_config();
    let engine = ChallengeEngine::new(config).expect("Failed to create engine");
    let mut challenge = engine
        .generate_challenge()
        .expect("Failed to generate challenge");
    challenge.bound_license_key = Some(license.key.clone());
    challenge.bound_product_slug = Some(product.slug.clone());
    challenge.require_gpv = fetched.require_gpv;

    assert!(!challenge.require_gpv, "Challenge should NOT require GPV");

    // Derive client secret
    let info = format!("none:{}:{}", runtime_code_hash(), challenge.id);
    let client_secret =
        derive_key(license.key.as_bytes(), info.as_bytes(), 32).expect("Failed to derive key");

    // Compute and verify HMAC proof only
    let ops_json = serde_json::to_string(&challenge.operations).unwrap();
    let hmac_proof = {
        use hmac::{Hmac, KeyInit, Mac};
        use sha2::Sha256;
        type HmacSha256 = Hmac<Sha256>;
        let mut mac = HmacSha256::new_from_slice(&client_secret).unwrap();
        mac.update(challenge.id.as_bytes());
        mac.update(ops_json.as_bytes());
        mac.finalize().into_bytes().to_vec()
    };

    let hmac_valid = {
        use hmac::{Hmac, KeyInit, Mac};
        use sha2::Sha256;
        type HmacSha256 = Hmac<Sha256>;
        let mut mac = HmacSha256::new_from_slice(&client_secret).unwrap();
        mac.update(challenge.id.as_bytes());
        mac.update(ops_json.as_bytes());
        mac.verify_slice(&hmac_proof).is_ok()
    };
    assert!(
        hmac_valid,
        "HMAC-only proof should verify for non-GPV product"
    );

    db.teardown().await;
}

/// GPV proof fails when client uses wrong license key (different derived secret).
#[tokio::test]
#[serial]
async fn test_gpv_proof_fails_wrong_key_with_db() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    // Insert product with require_gpv = true
    let mut product = create_test_product();
    product.require_gpv = true;
    product.slug = "gpv-wrong-key-test".to_string();

    sqlx::query(
        "INSERT INTO products (id, name, description, slug, key_slug, is_active, version, require_gpv, created_at, updated_at)
         VALUES ($1, $2, $3, $4, LEFT($4, 16), $5, $6, $7, $8, $9)",
    )
    .bind(product.id)
    .bind(&product.name)
    .bind(&product.description)
    .bind(&product.slug)
    .bind(product.is_active)
    .bind(&product.version)
    .bind(product.require_gpv)
    .bind(product.created_at)
    .bind(product.updated_at)
    .execute(&pool)
    .await
    .expect("Failed to insert product");

    let license = insert_test_license_active(&pool, product.id)
        .await
        .expect("Failed to insert license");

    // Generate challenge
    let config = test_challenge_config();
    let engine = ChallengeEngine::new(config).expect("Failed to create engine");
    let mut challenge = engine.generate_challenge().unwrap();
    challenge.bound_license_key = Some(license.key.clone());
    challenge.bound_product_slug = Some(product.slug.clone());
    challenge.require_gpv = true;

    // Client computes GPV proof with WRONG key
    let wrong_info = format!("none:{}:{}", runtime_code_hash(), challenge.id);
    let wrong_secret =
        derive_key(b"WRONG-LICENSE-KEY", wrong_info.as_bytes(), 32).expect("derive_key");

    let gpv_proof = gpv_proof_for(&wrong_secret, &challenge);

    // Server verifies with CORRECT key
    let correct_info = format!("none:{}:{}", runtime_code_hash(), challenge.id);
    let correct_secret =
        derive_key(license.key.as_bytes(), correct_info.as_bytes(), 32).expect("derive_key");

    let gpv_valid = gpv_verify(&correct_secret, &challenge, &gpv_proof);

    assert!(!gpv_valid, "GPV proof with wrong key should FAIL");

    db.teardown().await;
}

/// Verify product require_gpv flag persists correctly through DB round-trip.
#[tokio::test]
#[serial]
async fn test_require_gpv_db_roundtrip() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    // Insert product with require_gpv = true
    let mut product_gpv = create_test_product();
    product_gpv.require_gpv = true;
    product_gpv.slug = "roundtrip-gpv-on".to_string();

    sqlx::query(
        "INSERT INTO products (id, name, description, slug, key_slug, is_active, version, require_gpv, created_at, updated_at)
         VALUES ($1, $2, $3, $4, LEFT($4, 16), $5, $6, $7, $8, $9)",
    )
    .bind(product_gpv.id)
    .bind(&product_gpv.name)
    .bind(&product_gpv.description)
    .bind(&product_gpv.slug)
    .bind(product_gpv.is_active)
    .bind(&product_gpv.version)
    .bind(product_gpv.require_gpv)
    .bind(product_gpv.created_at)
    .bind(product_gpv.updated_at)
    .execute(&pool)
    .await
    .expect("Insert gpv-on product");

    // Insert product with require_gpv = false
    let product_no_gpv = insert_test_product(&pool)
        .await
        .expect("Insert default product");

    // Verify round-trip
    let fetched_gpv = ProductRepository::get_by_id(&pool, product_gpv.id)
        .await
        .expect("DB error")
        .expect("GPV product not found");
    assert!(
        fetched_gpv.require_gpv,
        "GPV product should have require_gpv=true"
    );

    let fetched_no_gpv = ProductRepository::get_by_id(&pool, product_no_gpv.id)
        .await
        .expect("DB error")
        .expect("Non-GPV product not found");
    assert!(
        !fetched_no_gpv.require_gpv,
        "Default product should have require_gpv=false"
    );

    // Also verify via get_by_slug
    let by_slug = ProductRepository::get_by_slug(&pool, "roundtrip-gpv-on")
        .await
        .expect("DB error")
        .expect("Product not found by slug");
    assert!(by_slug.require_gpv);

    db.teardown().await;
}

/// Multiple products with different GPV settings in the same DB.
/// Verifies that the challenge flow correctly picks up the per-product flag.
#[tokio::test]
#[serial]
async fn test_mixed_gpv_products_in_db() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    // Product A: GPV enabled
    let mut prod_a = create_test_product();
    prod_a.require_gpv = true;
    prod_a.slug = "prod-a-gpv".to_string();

    sqlx::query(
        "INSERT INTO products (id, name, description, slug, key_slug, is_active, version, require_gpv, created_at, updated_at)
         VALUES ($1, $2, $3, $4, LEFT($4, 16), $5, $6, $7, $8, $9)",
    )
    .bind(prod_a.id)
    .bind(&prod_a.name)
    .bind(&prod_a.description)
    .bind(&prod_a.slug)
    .bind(prod_a.is_active)
    .bind(&prod_a.version)
    .bind(prod_a.require_gpv)
    .bind(prod_a.created_at)
    .bind(prod_a.updated_at)
    .execute(&pool)
    .await
    .expect("Insert prod A");

    // Product B: GPV disabled (default)
    let prod_b = insert_test_product(&pool).await.expect("Insert prod B");

    // Simulate handler: look up product → determine require_gpv
    let fetched_a = ProductRepository::get_by_slug(&pool, &prod_a.slug)
        .await
        .expect("DB error")
        .expect("Prod A not found");
    let fetched_b = ProductRepository::get_by_slug(&pool, &prod_b.slug)
        .await
        .expect("DB error")
        .expect("Prod B not found");

    assert!(fetched_a.require_gpv, "Product A should require GPV");
    assert!(!fetched_b.require_gpv, "Product B should NOT require GPV");

    // Create licenses for both
    let lic_a = insert_test_license_active(&pool, prod_a.id).await.unwrap();
    let lic_b = insert_test_license_active(&pool, prod_b.id).await.unwrap();

    // Generate challenges for both
    let config = test_challenge_config();
    let engine = ChallengeEngine::new(config).unwrap();

    let mut chal_a = engine.generate_challenge().unwrap();
    chal_a.bound_product_slug = Some(prod_a.slug.clone());
    chal_a.bound_license_key = Some(lic_a.key.clone());
    chal_a.require_gpv = fetched_a.require_gpv;

    let mut chal_b = engine.generate_challenge().unwrap();
    chal_b.bound_product_slug = Some(prod_b.slug.clone());
    chal_b.bound_license_key = Some(lic_b.key.clone());
    chal_b.require_gpv = fetched_b.require_gpv;

    assert!(chal_a.require_gpv, "Challenge A should require GPV");
    assert!(!chal_b.require_gpv, "Challenge B should NOT require GPV");

    // Full dual-proof for product A
    let info_a = format!("none:{}:{}", runtime_code_hash(), chal_a.id);
    let secret_a = derive_key(lic_a.key.as_bytes(), info_a.as_bytes(), 32).unwrap();

    let gpv_proof_a = gpv_proof_for(&secret_a, &chal_a);

    // Server verifies GPV for product A
    let valid = gpv_verify(&secret_a, &chal_a, &gpv_proof_a);
    assert!(valid, "GPV dual-proof for product A should pass");

    db.teardown().await;
}
