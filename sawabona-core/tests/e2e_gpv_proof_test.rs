//! GPV (Geometric Proof Vector) end-to-end test against the REAL running Sawabona API.
//!
//! The existing e2e tests (`e2e_device_lifecycle`, `e2e_stripe_payment`)
//! only drive non-GPV products through `/api/v1/licenses/validate`,
//! which short-circuits the GPV branch and leaves `proof/*` at 0% line
//! coverage on the server side. This test fills that gap by exercising
//! the **dual-proof** path through the HTTP API:
//!
//!   1. Create a product with `require_gpv: true`
//!   2. Generate a challenge — server must return `require_gpv: true`
//!   3. Client computes HMAC proof **and** GPV proof
//!      (build tile → compute_gpv → HMAC over GPV)
//!   4. POST to `/api/v1/geometric-proof/prove` with both proofs
//!      → server runs `verify_proof` over both factors → `valid: true`
//!   5. Negative case: same request without `gpv_proof` → 400
//!   6. Negative case: tampered `gpv_proof` bytes → `valid: false`
//!
//! Requires: Sawabona API on :8888, Postgres at db:5432.
//! (Run: `SAWABONA_SERVER__PORT=8888 cargo run --bin sawabona-api`.)

use base64::Engine;
use sawabona_core::crypto;
use sawabona_core::proof::{
    build_tile, compute_gpv, compute_proof, derive_figure_index, derive_geo_params,
    derive_proof_key, figure_descriptor,
};
use sawabona_core::targets::resolve_collection;
use serde::Deserialize;
use serde_json::{json, Value};
use serial_test::serial;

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
    let c = reqwest::Client::new();
    match c.get(format!("{BASE}/health")).send().await {
        Ok(r) if r.status().is_success() => c,
        _ => {
            panic!("{NO_ENGINE}")
        }
    }
}

#[derive(Debug, Deserialize)]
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
    #[allow(dead_code)]
    id: String,
    key: Option<String>,
    status: String,
}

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

fn default_proof_version() -> u8 {
    1
}

#[derive(Debug, Deserialize)]
struct ChallengeResp {
    challenge_id: String,
    seed: u64,
    ops: Vec<Value>,
    require_gpv: bool,
    /// Proof protocol version the server issued for this challenge. Echoed
    /// back on the `/prove` request. Defaults to 1 if an older server omits it.
    #[serde(default = "default_proof_version")]
    proof_version: u8,
}

#[derive(Debug, Deserialize)]
struct ProveResp {
    valid: bool,
    #[allow(dead_code)]
    message: String,
}

/// Mirror of `geometric_op_to_engine_op` from
/// sawabona-api/src/handlers/geometric_proof.rs: convert a stored
/// `{op_type, params}` op into the `{type, ...params}` shape that
/// `build_tile()` expects.
fn geom_op_to_engine_op(v: &Value) -> Value {
    let obj = match v.as_object() {
        Some(o) => o,
        None => return v.clone(),
    };
    let op_type = obj
        .get("op_type")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let mut out = serde_json::Map::new();
    out.insert("type".into(), Value::String(op_type.into()));
    if let Some(params) = obj.get("params").and_then(|v| v.as_object()) {
        for (k, v) in params {
            out.insert(k.clone(), v.clone());
        }
    }
    Value::Object(out)
}

/// Derive the bootstrap secret (HKDF client secret).
fn derive_client_secret(license_key: &str, challenge_id: &str, device_hash: &str) -> Vec<u8> {
    let code_hash = crypto::sha256_hex(b"geometric_proof_core");
    let info = format!("{}:{}:{}", device_hash, code_hash, challenge_id);
    crypto::derive_key(license_key.as_bytes(), info.as_bytes(), 32).expect("derive_key")
}

/// Derive the descriptor-bound proof key and the selected figure index for the
/// canonical protocol: select a figure from the bootstrap secret and fold its
/// canonical descriptor into the final key via `derive_proof_key`. The figure
/// index drives the seeded single-figure tile (`build_tile`).
/// Which family this challenge draws from.
///
/// The challenge does NOT announce it — telling an observer the family would
/// hand them the twenty-four figures the proof is computed against. It is
/// derived from the same bootstrap secret as the figure index, and this file
/// used to read it off the response behind a serde default, which quietly
/// supplied "greek" the day the field went away.
fn derive_family(license_key: &str, challenge_id: &str, device_hash: &str) -> &'static str {
    let bootstrap = derive_client_secret(license_key, challenge_id, device_hash);
    sawabona_core::proof::derive_target_set(&bootstrap, challenge_id)
}

fn derive_proof_material(
    license_key: &str,
    challenge_id: &str,
    device_hash: &str,
) -> (Vec<u8>, usize) {
    let bootstrap = derive_client_secret(license_key, challenge_id, device_hash);
    let target_set = sawabona_core::proof::derive_target_set(&bootstrap, challenge_id);
    let collection = resolve_collection(target_set).expect("resolve target set");
    let figure_index = derive_figure_index(&bootstrap, challenge_id, collection.count());
    let descriptor =
        figure_descriptor(collection.as_ref(), figure_index).expect("selected figure descriptor");
    let key = derive_proof_key(&bootstrap, challenge_id, &descriptor);
    (key, figure_index)
}

/// Reproduce the server's HMAC proof exactly: signed under the descriptor-bound
/// proof key over `seed || challenge_id || per-op HMACs`.
fn compute_hmac_proof(
    license_key: &str,
    challenge_id: &str,
    seed: u64,
    ops: &[Value],
    device_hash: &str,
) -> Vec<u8> {
    let (proof_key, _) = derive_proof_material(license_key, challenge_id, device_hash);

    let mut payload = Vec::new();
    payload.extend_from_slice(&seed.to_le_bytes());
    payload.extend_from_slice(challenge_id.as_bytes());
    for op in ops {
        let op_json = serde_json::to_string(op).unwrap();
        let op_sig = crypto::hmac_sha256(&proof_key, op_json.as_bytes());
        payload.extend_from_slice(&op_sig);
    }
    crypto::hmac_sha256(&proof_key, &payload)
}

#[tokio::test]
#[serial]
async fn test_gpv_dual_proof_e2e() {
    let client = require_server().await;

    // ── Clean slate via direct DB ──────────────────────────────────
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&e2e_db_url())
        .await
        .expect("DB connection failed");
    sqlx::query("TRUNCATE products, licenses, plans, devices, revoked_keys CASCADE")
        .execute(&pool)
        .await
        .expect("Truncate failed");

    // ── 1. Create product with require_gpv=true ────────────────────
    let product: ProductResp = client
        .post(format!("{BASE}/api/v1/products"))
        .header("Authorization", api_key())
        .json(&json!({
            "name": "GPV Test App",
            "slug": "gpvtest",
            "version": "1.0",
            "description": "E2E GPV dual-proof test",
            "require_gpv": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(product.slug, "gpvtest");
    assert!(product.require_gpv, "Product must carry require_gpv=true");
    println!("Product created (require_gpv=true): {}", product.id);

    // ── 2. Plan + license ──────────────────────────────────────────
    let plan: PlanResp = client
        .post(format!("{BASE}/api/v1/plans"))
        .header("Authorization", api_key())
        .json(&json!({
            "name": "GPV Plan",
            "product_id": product.id,
            "tier": "starter",
            "price_monthly": 1999,
            "max_devices": 5,
            "description": "GPV"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let license: LicenseResp = client
        .post(format!("{BASE}/api/v1/licenses"))
        .header("Authorization", api_key())
        .json(&json!({
            "product_id": product.id,
            "plan_id": plan.id,
            "max_activations": 5,
            "duration_days": 365,
            "product_slug": "gpvtest"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(license.status, "active");
    let plaintext_key = license
        .key
        .expect("create_license must surface plaintext once");
    println!("License created");

    let device_hash = "a".repeat(64);

    // ── 3. Generate challenge — must come back with require_gpv=true ─
    let chal: ChallengeResp = client
        .post(format!("{BASE}/api/v1/geometric-proof/challenge"))
        .json(&json!({
            "license_key": plaintext_key,
            "product_slug": "gpvtest",
            "device_hash": device_hash
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        chal.require_gpv,
        "Challenge for a require_gpv=true product MUST carry require_gpv=true"
    );
    println!(
        "  Challenge {}: seed={}, ops={}, require_gpv={}",
        chal.challenge_id,
        chal.seed,
        chal.ops.len(),
        chal.require_gpv
    );

    // ── 4. Compute both proofs client-side ─────────────────────────
    // Both factors are signed under the descriptor-bound proof key over the
    // single SELECTED-figure tile with secret-derived seeded geometry.
    println!("  Challenge proof_version={}", chal.proof_version);
    let hmac_proof_bytes = compute_hmac_proof(
        &plaintext_key,
        &chal.challenge_id,
        chal.seed,
        &chal.ops,
        &device_hash,
    );
    let hmac_proof_b64 = base64::engine::general_purpose::STANDARD.encode(&hmac_proof_bytes);

    let (proof_key, figure_index) =
        derive_proof_material(&plaintext_key, &chal.challenge_id, &device_hash);
    let engine_ops: Vec<Value> = chal.ops.iter().map(geom_op_to_engine_op).collect();
    let collection = resolve_collection(derive_family(
        &plaintext_key,
        &chal.challenge_id,
        &device_hash,
    ))
    .expect("derived target set must resolve");
    // Mirror the shipped server (sawabona-api/src/handlers/gpv.rs): the
    // single-figure tile is built with secret-derived *seeded* geometry —
    // derive_geo_params(proof_key) perturbs sampling, phase, vertex jitter and
    // stroke order so the GPV is bound to the secret.
    let geo_params = derive_geo_params(&proof_key, &chal.challenge_id);
    let tile = build_tile(
        chal.seed,
        collection.as_ref(),
        &engine_ops,
        figure_index,
        &geo_params,
    )
    .expect("build_tile");
    assert!(tile.segment_count() > 0, "Tile must have segments");
    // Sign the canonical (quantized) GPV so client and server stay bit-identical
    // across platforms.
    let gpv = compute_gpv(&tile);
    let gpv_proof_bytes =
        compute_proof(&gpv, &chal.challenge_id, &proof_key).expect("compute_proof");
    let gpv_proof_b64 = base64::engine::general_purpose::STANDARD.encode(&gpv_proof_bytes);

    // ── 5. Positive: prove endpoint accepts both proofs ────────────
    let resp = client
        .post(format!("{BASE}/api/v1/geometric-proof/prove"))
        .json(&json!({
            "challenge_id": chal.challenge_id,
            "proof_data": hmac_proof_b64,
            "gpv_proof": gpv_proof_b64,
            "proof_version": chal.proof_version,
        }))
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let body: Value = resp.json().await.unwrap();
    assert!(
        status.is_success(),
        "Dual-proof verify failed: {} — {}",
        status,
        body
    );
    let prove: ProveResp = serde_json::from_value(body.clone()).unwrap();
    assert!(
        prove.valid,
        "Server must accept matching HMAC+GPV proofs: {}",
        body
    );
    println!("  ✓ Dual-proof accepted");

    // ── 6. Negative: missing gpv_proof for a require_gpv challenge ─
    // Fresh challenge — previous one was consumed.
    let chal2: ChallengeResp = client
        .post(format!("{BASE}/api/v1/geometric-proof/challenge"))
        .json(&json!({
            "license_key": plaintext_key,
            "product_slug": "gpvtest",
            "device_hash": device_hash
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let hmac2 = compute_hmac_proof(
        &plaintext_key,
        &chal2.challenge_id,
        chal2.seed,
        &chal2.ops,
        &device_hash,
    );
    let hmac2_b64 = base64::engine::general_purpose::STANDARD.encode(&hmac2);
    let resp = client
        .post(format!("{BASE}/api/v1/geometric-proof/prove"))
        .json(&json!({
            "challenge_id": chal2.challenge_id,
            "proof_data": hmac2_b64,
            "proof_version": chal2.proof_version,
            // gpv_proof intentionally omitted
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status().as_u16(),
        400,
        "Server must reject require_gpv challenge submitted without gpv_proof"
    );
    let err_body = resp.text().await.unwrap();
    assert!(
        err_body.to_lowercase().contains("gpv"),
        "Error message should mention GPV: {}",
        err_body
    );
    println!("  ✓ Missing gpv_proof → 400");

    // ── 7. Negative: tampered gpv_proof ────────────────────────────
    let chal3: ChallengeResp = client
        .post(format!("{BASE}/api/v1/geometric-proof/challenge"))
        .json(&json!({
            "license_key": plaintext_key,
            "product_slug": "gpvtest",
            "device_hash": device_hash
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let hmac3 = compute_hmac_proof(
        &plaintext_key,
        &chal3.challenge_id,
        chal3.seed,
        &chal3.ops,
        &device_hash,
    );
    let hmac3_b64 = base64::engine::general_purpose::STANDARD.encode(&hmac3);
    // Flip a byte in the GPV proof so HMAC over the tampered GPV no longer matches
    let mut tampered = gpv_proof_bytes.clone();
    tampered[0] ^= 0xFF;
    let tampered_b64 = base64::engine::general_purpose::STANDARD.encode(&tampered);
    let resp = client
        .post(format!("{BASE}/api/v1/geometric-proof/prove"))
        .json(&json!({
            "challenge_id": chal3.challenge_id,
            "proof_data": hmac3_b64,
            "gpv_proof": tampered_b64,
            "proof_version": chal3.proof_version,
        }))
        .send()
        .await
        .unwrap();
    let body: Value = resp.json().await.unwrap();
    let prove: ProveResp = serde_json::from_value(body.clone()).unwrap();
    assert!(!prove.valid, "Tampered gpv_proof MUST NOT verify: {}", body);
    println!("  ✓ Tampered gpv_proof → valid=false");

    pool.close().await;
    println!("\n=========================================");
    println!("  E2E GPV DUAL-PROOF TEST: ALL PASSED");
    println!("=========================================");
}
