//! E2E device lifecycle test against the REAL running Sawabona API server.
//!
//! Tests the complete flow with NO mocks:
//!   1. Create product + plan + license (server-generated key)
//!   2. Activate 3 devices including THIS REAL MACHINE's fingerprint
//!   3. Try a 4th device → activation limit enforced
//!   4. Revoke license → verify status, tombstone, and devices
//!   5. Issue NEW license → same real device activates on it (license portability)
//!
//! Requires: Sawabona API running on port 8888
//!           PostgreSQL at db:5432
//!           (Run: SAWABONA_SERVER__PORT=8888 cargo run --bin sawabona-api)

use base64::Engine;
use sawabona_core::proof::{derive_figure_index, derive_proof_key, figure_descriptor};
use sawabona_core::targets::resolve_collection;
use serde::Deserialize;
use serde_json::json;

/// Skip the entire test if the server is not running.
/// What to print when no engine answers.
///
/// Must PANIC here, never `std::process::exit(0)`: Cargo reports an exit(0) as
/// a pass — no `test result:` line, no count, nothing — so tests on a machine
/// with no local engine silently stop running and drift out of step with it for
/// months while nothing says so.
///
/// A test that cannot run must say so in a way that stops someone.
const NO_ENGINE: &str = "\
no Sawabona engine answered at http://127.0.0.1:8888.

These tests drive the real HTTP API. Without an engine they verify nothing, so
they refuse to report success rather than pass silently.

Start one:

  createdb sawabona_e2e_test
  export E2E_DB=postgres://postgres:postgres@localhost:5432/sawabona_e2e_test
  SAWABONA_DATABASE__URL=$E2E_DB sawabona db migrate

  SAWABONA_SERVER__PORT=8888 SAWABONA_SERVER__HOST=127.0.0.1 \\
  SAWABONA_DATABASE__URL=$E2E_DB SAWABONA_DATABASE__AUTO_MIGRATE=false \\
  SAWABONA_ADMIN_API_KEY=<a key> \\
    cargo run --bin sawabona-api

Then run the tests with the same SAWABONA_DATABASE__URL and
SAWABONA_ADMIN_API_KEY. The Stripe tests also need
SAWABONA_STRIPE_WEBHOOK_SECRET to match the engine's.
";

async fn require_server() -> reqwest::Client {
    let client = reqwest::Client::new();
    match client.get(format!("{BASE}/health")).send().await {
        Ok(resp) if resp.status().is_success() => client,
        _ => {
            panic!("{NO_ENGINE}")
        }
    }
}

const BASE: &str = "http://127.0.0.1:8888";
/// The key these tests authenticate with.
///
/// Must be an admin-tier key (from `SAWABONA_ADMIN_API_KEY`): catalog mutations
/// are admin-tier, and a *standard* key like `test-admin-key` gets
/// `403 {"error":"forbidden","message":"Forbidden: Admin-tier API key required"}`,
/// whose body parses as a product into `missing field `id`` — naming the
/// response shape, not the missing privilege.
/// Same shape as `e2e_adversarial_test::admin_key`.
fn api_key() -> String {
    std::env::var("SAWABONA_ADMIN_API_KEY")
        .map(|k| format!("ApiKey {}", k))
        .unwrap_or_else(|_| "ApiKey test-admin-key".to_string())
}

// ── Response types ──────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct ProductResp {
    id: String,
    slug: String,
    require_gpv: bool,
}

#[derive(Debug, Deserialize)]
struct PlanResp {
    id: String,
}

#[derive(Debug, Deserialize)]
struct LicenseResp {
    id: String,
    /// Plaintext license key — present **only** on the create
    /// response (post-FU2 the issuer drops the plaintext). Reads of
    /// existing licenses (GET /licenses/{id}) omit this field, so
    /// we deserialize it as Option to handle both shapes.
    #[serde(default)]
    key: Option<String>,
    status: String,
    max_activations: i32,
    current_activations: i32,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct ChallengeResp {
    challenge_id: String,
    seed: u64,
    ops: Vec<serde_json::Value>,
    require_gpv: bool,
}

#[derive(Debug, Deserialize)]
struct ErrorResp {
    message: String,
}

// ── Client-side proof computation (mirrors server algorithm) ────────────────

/// The database these tests may empty.
///
/// Must point at a database whose name marks it expendable: defaulting to
/// `…@db:5432/sawabona` truncates the development database (`db` resolves to
/// the same PostgreSQL as `localhost`). A name containing "test" is the only
/// signal that the data behind a connection string is expendable.
fn e2e_db_url() -> String {
    let url = std::env::var("SAWABONA_DATABASE__URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .unwrap_or_else(|_| "postgres://postgres:postgres@db:5432/sawabona_test".to_string());
    let name = url
        .rsplit('/')
        .next()
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("");
    assert!(
        name.contains("test"),
        "refusing to TRUNCATE database {name:?}: this suite destroys every row \
         in the tables it touches, so it only runs against a disposable database."
    );
    url
}

/// Reproduce the server's HMAC proof.
///
/// Steps 2-3 used to sign with the bootstrap secret directly. The engine now
/// selects a figure from that secret and folds the figure's canonical
/// descriptor into the final key, so that a proof is bound to the chosen
/// primitive (`geometric_proof.rs`). This mirror was never updated, and every
/// activation answered `400 Bad Request: Proof verification failed`.
///
/// `e2e_gpv_proof_test::derive_proof_material` is the version that stayed
/// current; this is the same computation.
fn compute_client_proof(
    license_key: &str,
    challenge_id: &str,
    seed: u64,
    ops: &[serde_json::Value],
    device_hash: &str,
) -> String {
    // 1. Bootstrap secret (HKDF over the licence key)
    let code_hash = sawabona_core::crypto::sha256_hex(b"geometric_proof_core");
    let info = format!("{}:{}:{}", device_hash, code_hash, challenge_id);
    let bootstrap = sawabona_core::crypto::derive_key(license_key.as_bytes(), info.as_bytes(), 32)
        .expect("Key derivation failed");

    // 2. Select the family, then the figure, then bind its descriptor into the
    //    proof key. The family is NOT announced: the challenge used to carry a
    //    `target_set` string and this struct kept a serde default for it, so
    //    when the field went away the default quietly supplied "greek" and every
    //    proof was computed against the wrong twenty-four figures. A missing
    //    field that defaults is worse than one that fails to parse.
    let target_set = sawabona_core::proof::derive_target_set(&bootstrap, challenge_id);
    let collection = resolve_collection(target_set).expect("resolve target set");
    let figure_index = derive_figure_index(&bootstrap, challenge_id, collection.count());
    let descriptor =
        figure_descriptor(collection.as_ref(), figure_index).expect("selected figure descriptor");
    let proof_key = derive_proof_key(&bootstrap, challenge_id, &descriptor);

    // 3. Build proof data under that key
    let mut proof_data = Vec::new();
    proof_data.extend_from_slice(&seed.to_le_bytes());
    proof_data.extend_from_slice(challenge_id.as_bytes());
    for op in ops {
        let op_json = serde_json::to_string(op).unwrap();
        let op_sig = sawabona_core::crypto::hmac_sha256(&proof_key, op_json.as_bytes());
        proof_data.extend_from_slice(&op_sig);
    }

    // 4. Final HMAC, base64-encoded
    let proof = sawabona_core::crypto::hmac_sha256(&proof_key, &proof_data);
    base64::engine::general_purpose::STANDARD.encode(&proof)
}

// ── The E2E test ────────────────────────────────────────────────────────────

#[tokio::test]
async fn test_full_device_lifecycle_e2e() {
    let client = require_server().await;

    // ── Step 1: Clean slate ─────────────────────────────────────────────
    // Truncate tables via direct DB (test isolation)
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&e2e_db_url())
        .await
        .expect("DB connection failed");

    sqlx::query("TRUNCATE products, licenses, plans, devices, revoked_keys CASCADE")
        .execute(&pool)
        .await
        .expect("Truncate failed");

    // ── Step 2: Create product ──────────────────────────────────────────
    let product: ProductResp = client
        .post(format!("{BASE}/api/v1/products"))
        .header("Authorization", api_key())
        .json(&json!({
            "name": "DeviceTest App",
            "slug": "devtest",
            "version": "1.0",
            "description": "E2E device lifecycle test",
            "require_gpv": false
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(product.slug, "devtest");
    println!("Product created: {}", product.id);

    // ── Step 3: Create plan ─────────────────────────────────────────────
    let plan: PlanResp = client
        .post(format!("{BASE}/api/v1/plans"))
        .header("Authorization", api_key())
        .json(&json!({
            "name": "Device Plan",
            "product_id": product.id,
            "tier": "starter",
            "price_monthly": 1999,
            "max_devices": 3,
            "description": "Max 3 devices"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    println!("Plan created: {}", plan.id);

    // ── Step 4: Create license (max_activations=3, server-generated key) ─
    let license: LicenseResp = client
        .post(format!("{BASE}/api/v1/licenses"))
        .header("Authorization", api_key())
        .json(&json!({
            "product_id": product.id,
            "plan_id": plan.id,
            "max_activations": 3,
            "duration_days": 365,
            "product_slug": "devtest"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(license.status, "active");
    assert_eq!(license.max_activations, 3);
    assert_eq!(license.current_activations, 0);
    // Capture the plaintext from the create response — this is the
    // only moment the issuer surfaces it (FU2 hash-only contract).
    let plaintext_key: String = license
        .key
        .clone()
        .expect("create_license must return plaintext exactly once");
    println!("License created: {} (key: {})", license.id, plaintext_key);

    // ── Step 5: Activate 3 devices (one is THIS REAL MACHINE) ─────────
    // Build real fingerprint from this machine's hardware identity
    let real_fingerprint = {
        let machine_id = std::fs::read_to_string("/etc/machine-id")
            .unwrap_or_else(|_| "unknown-machine".to_string())
            .trim()
            .to_string();
        let hostname = std::process::Command::new("hostname")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_else(|_| "unknown-host".to_string());
        let kernel = std::process::Command::new("uname")
            .arg("-r")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_else(|_| "unknown-kernel".to_string());
        let cpu = std::fs::read_to_string("/proc/cpuinfo")
            .unwrap_or_default()
            .lines()
            .find(|l| l.starts_with("model name"))
            .map(|l| l.split(':').nth(1).unwrap_or("").trim().to_string())
            .unwrap_or_else(|| "unknown-cpu".to_string());
        let input = format!("{}:{}:{}:{}", machine_id, cpu, hostname, kernel);
        sawabona_core::crypto::sha256_hex(input.as_bytes())
    };
    println!("  Real device fingerprint: {}", real_fingerprint);

    let devices = [
        // THIS machine — real hardware fingerprint
        (
            real_fingerprint.as_str(),
            "DevContainer WSL2",
            "desktop",
            "Linux",
            "6.6-WSL2",
        ),
        // Emulated mobile device
        (
            "e3a1b7f9c2d8e4f0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6071",
            "iPhone 16 Pro",
            "mobile",
            "iOS",
            "19.1",
        ),
        // Emulated server
        (
            "f0e1d2c3b4a5968778695a4b3c2d1e0f1a2b3c4d5e6f708192a3b4c5d6e7f809",
            "Production Server",
            "server",
            "Linux",
            "6.8-ubuntu",
        ),
    ];

    for (i, (fingerprint, name, device_type, os, os_ver)) in devices.iter().enumerate() {
        // 5a. Get challenge from server
        let challenge: ChallengeResp = client
            .post(format!("{BASE}/api/v1/geometric-proof/challenge"))
            .json(&json!({
                "license_key": plaintext_key,
                "product_slug": "devtest",
                "device_hash": fingerprint
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        println!(
            "  Device {}: challenge={}, seed={}, ops={}",
            i + 1,
            challenge.challenge_id,
            challenge.seed,
            challenge.ops.len()
        );

        // 5b. Compute proof client-side
        let proof = compute_client_proof(
            &plaintext_key,
            &challenge.challenge_id,
            challenge.seed,
            &challenge.ops,
            fingerprint,
        );

        // 5c. Validate with device fingerprint → device gets activated
        let resp = client
            .post(format!("{BASE}/api/v1/licenses/validate"))
            .json(&json!({
                "license_key": plaintext_key,
                "proof": {
                    "challenge_id": challenge.challenge_id,
                    "proof": proof
                },
                "device_fingerprint": fingerprint,
                "device_name": name,
                "device_type": device_type,
                "device_os": os,
                "device_os_version": os_ver
            }))
            .send()
            .await
            .unwrap();

        let status = resp.status();
        assert!(
            status.is_success(),
            "Device {} activation failed with {}: {}",
            i + 1,
            status,
            resp.text().await.unwrap()
        );

        // Re-parse since we consumed resp
        // Instead, let's verify via DB
        let (dev_count,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM devices WHERE license_id = $1::uuid AND is_active = true",
        )
        .bind(&license.id)
        .fetch_one(&pool)
        .await
        .unwrap();

        assert_eq!(
            dev_count,
            (i + 1) as i64,
            "Should have {} active devices after activation {}",
            i + 1,
            i + 1
        );

        println!(
            "  Device {} activated: {} ({}) — total active: {}",
            i + 1,
            name,
            fingerprint,
            dev_count
        );
    }

    // ── Step 6: Verify license shows 3 activations ──────────────────────
    let updated_license: LicenseResp = client
        .get(format!("{BASE}/api/v1/licenses/{}", license.id))
        .header("Authorization", api_key())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(updated_license.current_activations, 3);
    assert_eq!(updated_license.max_activations, 3);
    println!(
        "License activations: {}/{}",
        updated_license.current_activations, updated_license.max_activations
    );

    // ── Step 7: Try a 4th device → should be REJECTED ───────────────────
    let challenge4: ChallengeResp = client
        .post(format!("{BASE}/api/v1/geometric-proof/challenge"))
        .json(&json!({
            "license_key": plaintext_key,
            "product_slug": "devtest",
            "device_hash": "fp-overflow-device"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let proof4 = compute_client_proof(
        &plaintext_key,
        &challenge4.challenge_id,
        challenge4.seed,
        &challenge4.ops,
        "fp-overflow-device",
    );

    let resp4 = client
        .post(format!("{BASE}/api/v1/licenses/validate"))
        .json(&json!({
            "license_key": plaintext_key,
            "proof": {
                "challenge_id": challenge4.challenge_id,
                "proof": proof4
            },
            "device_fingerprint": "fp-overflow-device",
            "device_name": "Overflow Device",
            "device_type": "desktop"
        }))
        .send()
        .await
        .unwrap();

    let status4 = resp4.status().as_u16();
    let body4: ErrorResp = resp4.json().await.unwrap();
    assert_eq!(
        status4, 403,
        "4th device should be rejected (403 Forbidden)"
    );
    assert!(
        body4.message.contains("Activation limit"),
        "Should mention activation limit, got: {}",
        body4.message
    );
    println!("4th device correctly rejected: {}", body4.message);

    // ── Step 8: Re-validate THIS REAL DEVICE (should succeed, not double-count) ─
    let challenge_re: ChallengeResp = client
        .post(format!("{BASE}/api/v1/geometric-proof/challenge"))
        .json(&json!({
            "license_key": plaintext_key,
            "product_slug": "devtest",
            "device_hash": real_fingerprint
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let proof_re = compute_client_proof(
        &plaintext_key,
        &challenge_re.challenge_id,
        challenge_re.seed,
        &challenge_re.ops,
        &real_fingerprint,
    );

    let resp_re = client
        .post(format!("{BASE}/api/v1/licenses/validate"))
        .json(&json!({
            "license_key": plaintext_key,
            "proof": {
                "challenge_id": challenge_re.challenge_id,
                "proof": proof_re
            },
            "device_fingerprint": real_fingerprint,
            "device_name": "DevContainer WSL2",
            "device_type": "desktop"
        }))
        .send()
        .await
        .unwrap();

    assert!(
        resp_re.status().is_success(),
        "Re-validation of real device should succeed"
    );

    // Activations should still be 3 (not incremented)
    let (activations,): (i32,) =
        sqlx::query_as("SELECT current_activations FROM licenses WHERE id = $1::uuid")
            .bind(&license.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        activations, 3,
        "Re-validation should NOT increment activation count"
    );
    println!("Re-validation of existing device: OK (activations still 3)");

    // ── Step 9: Show all devices in DB ──────────────────────────────────
    let rows: Vec<(String, String, String, Option<String>, bool)> = sqlx::query_as(
        "SELECT name, fingerprint, device_type, os, is_active FROM devices WHERE license_id = $1::uuid ORDER BY created_at",
    )
    .bind(&license.id)
    .fetch_all(&pool)
    .await
    .unwrap();

    println!("\n--- Devices registered ---");
    for (name, fp, dtype, os, active) in &rows {
        println!(
            "  {} | {} | {} | {} | active={}",
            name,
            fp,
            dtype,
            os.as_deref().unwrap_or("n/a"),
            active
        );
    }
    assert_eq!(rows.len(), 3, "Should have exactly 3 devices");

    // ── Step 10: Revoke the license ─────────────────────────────────────
    let revoke_resp = client
        .post(format!("{BASE}/api/v1/licenses/{}/revoke", license.id))
        .header("Authorization", api_key())
        .send()
        .await
        .unwrap();

    assert!(
        revoke_resp.status().is_success(),
        "Revocation should succeed"
    );
    println!("\nLicense revoked.");

    // ── Step 11: Verify post-revocation state ───────────────────────────
    // License status
    let (status,): (String,) = sqlx::query_as("SELECT status FROM licenses WHERE id = $1::uuid")
        .bind(&license.id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(status, "revoked");

    // Tombstone exists
    let (tombstone_count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM revoked_keys WHERE original_license_id = $1::uuid")
            .bind(&license.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(tombstone_count, 1, "Should have exactly 1 tombstone");

    // Devices are still there (not deleted — revocation doesn't remove devices)
    let (device_count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM devices WHERE license_id = $1::uuid")
            .bind(&license.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        device_count, 3,
        "Devices should still exist after revocation"
    );

    // ── Step 12: Try to use revoked license → should FAIL ───────────────
    let challenge_dead = client
        .post(format!("{BASE}/api/v1/geometric-proof/challenge"))
        .json(&json!({
            "license_key": plaintext_key,
            "product_slug": "devtest",
            "device_hash": real_fingerprint
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(
        challenge_dead.status().as_u16(),
        400,
        "Challenge for revoked license should fail"
    );
    println!("Post-revocation challenge correctly rejected.");

    // ═════════════════════════════════════════════════════════════════════
    // Step 13: NEW LICENSE on the SAME REAL DEVICE that had a revoked one
    // ═════════════════════════════════════════════════════════════════════
    // Real-world scenario: customer's license was revoked (e.g. upgrade,
    // policy violation, etc.), they purchase a new one. The same physical
    // device must be able to activate on the new license.
    println!("\n--- NEW LICENSE ON DEVICE WITH REVOKED LICENSE ---");

    let license2: LicenseResp = client
        .post(format!("{BASE}/api/v1/licenses"))
        .header("Authorization", api_key())
        .json(&json!({
            "product_id": product.id,
            "plan_id": plan.id,
            "max_activations": 5,
            "duration_days": 365,
            "product_slug": "devtest"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(license2.status, "active");
    let plaintext_key_2: String = license2
        .key
        .clone()
        .expect("create_license must return plaintext exactly once");
    assert_ne!(
        plaintext_key_2, plaintext_key,
        "New license must have a different key"
    );
    println!(
        "New license created: {} (key: {})",
        license2.id, plaintext_key_2
    );

    // Activate THIS REAL DEVICE on the new license
    let challenge_new: ChallengeResp = client
        .post(format!("{BASE}/api/v1/geometric-proof/challenge"))
        .json(&json!({
            "license_key": plaintext_key_2,
            "product_slug": "devtest",
            "device_hash": real_fingerprint
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let proof_new = compute_client_proof(
        &plaintext_key_2,
        &challenge_new.challenge_id,
        challenge_new.seed,
        &challenge_new.ops,
        &real_fingerprint,
    );

    let resp_new = client
        .post(format!("{BASE}/api/v1/licenses/validate"))
        .json(&json!({
            "license_key": plaintext_key_2,
            "proof": {
                "challenge_id": challenge_new.challenge_id,
                "proof": proof_new
            },
            "device_fingerprint": real_fingerprint,
            "device_name": "DevContainer WSL2",
            "device_type": "desktop",
            "device_os": "Linux",
            "device_os_version": "6.6-WSL2"
        }))
        .send()
        .await
        .unwrap();

    let new_status = resp_new.status();
    assert!(
        new_status.is_success(),
        "Real device should activate on new license after old one was revoked: {}",
        new_status
    );
    println!("Real device activated on NEW license: OK");

    // Verify: device is now registered under the NEW license
    let (new_dev_count,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM devices WHERE license_id = $1::uuid AND fingerprint = $2 AND is_active = true",
    )
    .bind(&license2.id)
    .bind(&real_fingerprint)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        new_dev_count, 1,
        "Real device should be registered under new license"
    );

    // Verify: device is still on the OLD revoked license too (not deleted)
    let (old_dev_count,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM devices WHERE license_id = $1::uuid AND fingerprint = $2",
    )
    .bind(&license.id)
    .bind(&real_fingerprint)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        old_dev_count, 1,
        "Device record on old license should still exist"
    );

    // New license should have 1 activation
    let license2_updated: LicenseResp = client
        .get(format!("{BASE}/api/v1/licenses/{}", license2.id))
        .header("Authorization", api_key())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(license2_updated.current_activations, 1);
    println!(
        "New license activations: {}/{}",
        license2_updated.current_activations, license2_updated.max_activations
    );

    // Also activate the emulated iPhone on the new license
    let challenge_iphone: ChallengeResp = client
        .post(format!("{BASE}/api/v1/geometric-proof/challenge"))
        .json(&json!({
            "license_key": plaintext_key_2,
            "product_slug": "devtest",
            "device_hash": "e3a1b7f9c2d8e4f0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6071"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let proof_iphone = compute_client_proof(
        &plaintext_key_2,
        &challenge_iphone.challenge_id,
        challenge_iphone.seed,
        &challenge_iphone.ops,
        "e3a1b7f9c2d8e4f0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6071",
    );

    let resp_iphone = client
        .post(format!("{BASE}/api/v1/licenses/validate"))
        .json(&json!({
            "license_key": plaintext_key_2,
            "proof": {
                "challenge_id": challenge_iphone.challenge_id,
                "proof": proof_iphone
            },
            "device_fingerprint": "e3a1b7f9c2d8e4f0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6071",
            "device_name": "iPhone 16 Pro",
            "device_type": "mobile",
            "device_os": "iOS",
            "device_os_version": "19.1"
        }))
        .send()
        .await
        .unwrap();

    assert!(
        resp_iphone.status().is_success(),
        "iPhone should activate on new license"
    );
    println!("iPhone activated on new license: OK");

    // Final DB state
    println!("\n--- Final device state across both licenses ---");
    // Per FU2 hash-only doctrine, licenses.key plaintext column is gone;
    // we surface a short suffix of key_hash so the debug print still
    // distinguishes devices across the two licenses.
    let all_devices: Vec<(String, String, String, String, bool)> = sqlx::query_as(
        "SELECT d.name, d.fingerprint, d.device_type, l.key_hash, d.is_active \
         FROM devices d JOIN licenses l ON d.license_id = l.id \
         ORDER BY l.created_at, d.created_at",
    )
    .fetch_all(&pool)
    .await
    .unwrap();

    for (name, fp, dtype, lic_hash, active) in &all_devices {
        let fp_short = if fp.len() > 16 { &fp[..16] } else { fp };
        println!(
            "  {} | {}... | {} | key_hash=...{} | active={}",
            name,
            fp_short,
            dtype,
            &lic_hash[lic_hash.len().saturating_sub(8)..],
            active
        );
    }

    // ── Final summary ───────────────────────────────────────────────────
    println!("\n=========================================");
    println!("  E2E DEVICE LIFECYCLE TEST: ALL PASSED");
    println!("=========================================");
    println!(
        "  Real device fingerprint: {}...{}",
        &real_fingerprint[..8],
        &real_fingerprint[56..]
    );
    println!("  License 1 key: {} (REVOKED)", plaintext_key);
    println!("  License 2 key: {} (ACTIVE)", plaintext_key_2);
    println!("  Devices on L1: 3 (revoked license, still in DB)");
    println!("  Devices on L2: 2 (real device + iPhone, new license)");
    println!("  Activation limit: enforced (4th device rejected on L1)");
    println!("  License portability: real device moved from revoked L1 to active L2");

    pool.close().await;
}
