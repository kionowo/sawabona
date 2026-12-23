//! Admin-side license lifecycle e2e — drives the routes the existing
//! e2e tests didn't reach:
//!
//!   1. `POST /licenses/{id}/revoke` — revoke + tombstone + revalidation 400
//!   2. `POST /licenses/{id}/rotate` — admin rotation, plaintext surfaced once
//!   3. `POST /licenses/{id}/transfer` — admin cross-tenant transfer
//!   4. `POST /licenses/{id}/offline-token` — Ed25519-signed envelope
//!   5. Expired licenses: status flips to `expired` once `expires_at < now`,
//!      and `/licenses/validate` returns 400 against them.
//!
//! All flows go through the real HTTP API; no internal-import shortcuts
//! (per the workspace evaluation-discipline rule). The admin-gated
//! routes require the *full* admin API key from `.env`
//! (`SAWABONA_ADMIN_API_KEY`), not the dev-config "test-admin-key"
//! shorthand — the latter is registered as a regular key, not an admin.

use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sawabona_core::catalog::{public_key_b64_from_seed, signing_key_from_b64};
use sawabona_core::crypto;
use sawabona_core::proof::{derive_figure_index, derive_proof_key, figure_descriptor};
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

/// The dev-config key, which is registered as a *standard* key — never an
/// admin. The negative cases below need a caller the engine will refuse, and
/// that is this one.
const NON_ADMIN_KEY: &str = "ApiKey test-admin-key";

/// Whether a real admin key was supplied. Tests whose happy path needs admin
/// rights skip when it was not, rather than assert against a key that cannot
/// pass.
fn have_admin_key() -> bool {
    std::env::var("SAWABONA_ADMIN_API_KEY")
        .map(|k| !k.is_empty())
        .unwrap_or(false)
}

/// Kept as a separate name because the admin-gated routes below read as
/// admin-gated at the call site.
fn admin_api_key() -> String {
    api_key()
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
    #[allow(dead_code)]
    slug: String,
}

#[derive(Debug, Deserialize)]
struct PlanResp {
    id: String,
}

#[derive(Debug, Deserialize)]
struct LicenseResp {
    id: String,
    key: Option<String>,
    status: String,
}

#[derive(Debug, Deserialize)]
struct ChallengeResp {
    challenge_id: String,
    seed: u64,
    ops: Vec<Value>,
}

#[derive(Debug, Deserialize)]
struct OfflineTokenEnvelope {
    schema_version: u32,
    payload_b64: String,
    signature: String,
}

/// Create a brand-new product/plan/license tuple (independent per test).
async fn fresh_license(
    client: &reqwest::Client,
    slug_suffix: &str,
) -> (String, String, String, String) {
    let product: ProductResp = client
        .post(format!("{BASE}/api/v1/products"))
        .header("Authorization", api_key())
        .json(&json!({
            "name": format!("Admin E2E {}", slug_suffix),
            "slug": format!("admin-e2e-{}", slug_suffix),
            // A short code of its own: the slug carries a random suffix so runs
            // do not collide, which puts it over the 8 characters a licence-key
            // code allows — see `catalog::effective_key_slug`.
            "key_slug": format!("ae{}", &uuid::Uuid::new_v4().simple().to_string()[..6]),
            "version": "1.0",
            "description": "Admin e2e",
            "require_gpv": false
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let plan: PlanResp = client
        .post(format!("{BASE}/api/v1/plans"))
        .header("Authorization", api_key())
        .json(&json!({
            "name": "Plan", "product_id": product.id, "tier": "starter",
            "price_monthly": 1999, "max_devices": 3, "description": "p"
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
            "max_activations": 3,
            "duration_days": 365,
            "product_slug": format!("admin-e2e-{}", slug_suffix),
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(license.status, "active");
    let key = license
        .key
        .expect("create_license must surface plaintext once");
    (product.id, plan.id, license.id, key)
}

/// Reproduce the server's HMAC proof.
///
/// This used to sign with the bootstrap secret directly. The engine now
/// selects a figure from that secret and folds the figure's canonical
/// descriptor into the final proof key (`geometric_proof.rs`: "so every proof
/// (HMAC and GPV) is bound to the chosen primitive"), and this mirror was
/// never updated — every activation answered
/// `400 Bad Request: Proof verification failed`.
///
/// Same shape as `e2e_gpv_proof_test::derive_proof_material`, which stayed
/// current because that file was maintained alongside the change.
fn compute_hmac_proof(
    license_key: &str,
    challenge_id: &str,
    seed: u64,
    ops: &[Value],
    device_hash: &str,
) -> String {
    let code_hash = crypto::sha256_hex(b"geometric_proof_core");
    let info = format!("{}:{}:{}", device_hash, code_hash, challenge_id);
    let bootstrap = crypto::derive_key(license_key.as_bytes(), info.as_bytes(), 32).unwrap();

    // The family is not announced. A client derives it from the same bootstrap
    // secret as the figure index; this file read it off the challenge behind a
    // serde default, which supplied "greek" once the field went away.
    let target_set = sawabona_core::proof::derive_target_set(&bootstrap, challenge_id);
    let collection = resolve_collection(target_set).expect("resolve target set");
    let figure_index = derive_figure_index(&bootstrap, challenge_id, collection.count());
    let descriptor =
        figure_descriptor(collection.as_ref(), figure_index).expect("selected figure descriptor");
    let proof_key = derive_proof_key(&bootstrap, challenge_id, &descriptor);

    let mut payload = Vec::new();
    payload.extend_from_slice(&seed.to_le_bytes());
    payload.extend_from_slice(challenge_id.as_bytes());
    for op in ops {
        let s = serde_json::to_string(op).unwrap();
        payload.extend_from_slice(&crypto::hmac_sha256(&proof_key, s.as_bytes()));
    }
    base64::engine::general_purpose::STANDARD.encode(crypto::hmac_sha256(&proof_key, &payload))
}

async fn activate_one_device(
    client: &reqwest::Client,
    license_key: &str,
    product_slug: &str,
    fingerprint: &str,
) {
    let chal: ChallengeResp = client
        .post(format!("{BASE}/api/v1/geometric-proof/challenge"))
        .json(&json!({
            "license_key": license_key, "product_slug": product_slug,
            "device_hash": fingerprint
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let proof = compute_hmac_proof(
        license_key,
        &chal.challenge_id,
        chal.seed,
        &chal.ops,
        fingerprint,
    );
    let resp = client
        .post(format!("{BASE}/api/v1/licenses/validate"))
        .json(&json!({
            "license_key": license_key,
            "proof": { "challenge_id": chal.challenge_id, "proof": proof },
            "device_fingerprint": fingerprint,
            "device_name": "AdminTestDevice",
            "device_type": "desktop",
            "device_os": "Linux",
            "device_os_version": "1.0"
        }))
        .send()
        .await
        .unwrap();
    assert!(
        resp.status().is_success(),
        "Device activation failed: {} — {}",
        resp.status(),
        resp.text().await.unwrap_or_default()
    );
}

// ─────────────────────────────────────────────────────────────────────
// 1. REVOKE
// ─────────────────────────────────────────────────────────────────────

#[tokio::test]
#[serial]
async fn test_revoke_license_e2e() {
    let client = require_server().await;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&e2e_db_url())
        .await
        .unwrap();
    sqlx::query("TRUNCATE products, licenses, plans, devices, revoked_keys CASCADE")
        .execute(&pool)
        .await
        .unwrap();

    let (_pid, _plid, lic_id, key) = fresh_license(&client, "revoke").await;
    let fp = "1".repeat(64);
    activate_one_device(&client, &key, "admin-e2e-revoke", &fp).await;

    // ── Revoke
    let resp = client
        .post(format!("{BASE}/api/v1/licenses/{}/revoke", lic_id))
        .header("Authorization", api_key())
        .send()
        .await
        .unwrap();
    assert!(
        resp.status().is_success(),
        "Revoke failed: {}",
        resp.status()
    );

    // ── Status flipped + tombstone written
    let (status, key_hash): (String, String) =
        sqlx::query_as("SELECT status::text, key_hash FROM licenses WHERE id = $1::uuid")
            .bind(&lic_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(status, "revoked");
    let tomb_count: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM revoked_keys WHERE key_hash = $1")
            .bind(&key_hash)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(tomb_count.0, 1, "Tombstone row must exist");

    // ── Post-revoke validation: challenge issuance for a revoked license must fail
    let resp = client
        .post(format!("{BASE}/api/v1/geometric-proof/challenge"))
        .json(&json!({
            "license_key": key, "product_slug": "admin-e2e-revoke",
            "device_hash": fp
        }))
        .send()
        .await
        .unwrap();
    assert!(
        !resp.status().is_success(),
        "Revoked license must not yield a challenge ({})",
        resp.status()
    );

    println!("  ✓ Revoke → status=revoked, tombstone written, challenge denied");
    pool.close().await;
}

// ─────────────────────────────────────────────────────────────────────
// 2. ROTATE
// ─────────────────────────────────────────────────────────────────────

#[tokio::test]
#[serial]
async fn test_rotate_license_e2e() {
    let client = require_server().await;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&e2e_db_url())
        .await
        .unwrap();
    sqlx::query("TRUNCATE products, licenses, plans, devices, revoked_keys CASCADE")
        .execute(&pool)
        .await
        .unwrap();

    let (_pid, _plid, lic_id, old_key) = fresh_license(&client, "rotate").await;
    let old_hash: (String,) = sqlx::query_as("SELECT key_hash FROM licenses WHERE id = $1::uuid")
        .bind(&lic_id)
        .fetch_one(&pool)
        .await
        .unwrap();

    let resp = client
        .post(format!("{BASE}/api/v1/licenses/{}/rotate", lic_id))
        .header("Authorization", api_key())
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let body: Value = resp.json().await.unwrap();
    assert!(status.is_success(), "Rotate failed: {} — {}", status, body);

    let new_key = body["key"]
        .as_str()
        .expect("rotate must surface new plaintext");
    assert_ne!(new_key, old_key, "Rotated key must differ from old");

    // Old hash should be in tombstone, license now carries a new hash.
    let tomb: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM revoked_keys WHERE key_hash = $1")
        .bind(&old_hash.0)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(tomb.0, 1, "Pre-rotation hash must be tombstoned");

    let new_hash: (String,) = sqlx::query_as("SELECT key_hash FROM licenses WHERE id = $1::uuid")
        .bind(&lic_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_ne!(
        new_hash.0, old_hash.0,
        "Stored hash must change after rotate"
    );

    println!("  ✓ Rotate → new plaintext surfaced once, old hash tombstoned");
    pool.close().await;
}

// ─────────────────────────────────────────────────────────────────────
// 3. TRANSFER (admin-only)
// ─────────────────────────────────────────────────────────────────────

#[tokio::test]
#[serial]
async fn test_transfer_license_e2e() {
    let client = require_server().await;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&e2e_db_url())
        .await
        .unwrap();
    sqlx::query("TRUNCATE products, licenses, plans, devices, revoked_keys CASCADE")
        .execute(&pool)
        .await
        .unwrap();

    let (_pid, _plid, src_id, _old_key) = fresh_license(&client, "transfer").await;
    let admin_auth = admin_api_key();

    // Negative: non-admin caller must hit 403. This one is deliberately NOT
    // the admin key — sending admin here would make the assertion unfailable.
    let resp = client
        .post(format!("{BASE}/api/v1/licenses/{}/transfer", src_id))
        .header("Authorization", NON_ADMIN_KEY)
        .json(&json!({"to_tenant_id": "newtnt", "reason": "ownership change"}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status().as_u16(),
        403,
        "Transfer must reject non-admin caller (got {})",
        resp.status()
    );

    if !have_admin_key() {
        eprintln!("  SKIP transfer happy-path — SAWABONA_ADMIN_API_KEY not set");
        return;
    }

    let resp = client
        .post(format!("{BASE}/api/v1/licenses/{}/transfer", src_id))
        .header("Authorization", admin_auth)
        .json(&json!({"to_tenant_id": "newtnt", "reason": "ownership change"}))
        .send()
        .await
        .unwrap();
    let st = resp.status();
    let body: Value = resp.json().await.unwrap();
    assert_eq!(st.as_u16(), 201, "Transfer must 201: got {} — {}", st, body);
    let new_lic_id = body["id"].as_str().unwrap();
    let new_key = body["key"]
        .as_str()
        .expect("transfer must surface new plaintext once");
    assert_ne!(new_lic_id, src_id, "Transfer must mint a new license row");

    // Source license is now revoked, destination is active under new tenant.
    let (src_status,): (String,) =
        sqlx::query_as("SELECT status::text FROM licenses WHERE id = $1::uuid")
            .bind(&src_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        src_status, "revoked",
        "Source must be revoked after transfer"
    );

    let (dst_status, dst_tnt): (String, String) =
        sqlx::query_as("SELECT status::text, tenant_id FROM licenses WHERE id = $1::uuid")
            .bind(new_lic_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(dst_status, "active");
    assert_eq!(dst_tnt, "newtnt");

    // Plaintext smell-check: new key carries the {tenant} segment.
    assert!(
        new_key.contains("newtnt"),
        "New key must embed destination tenant: {}",
        new_key
    );

    println!("  ✓ Transfer → 403 for non-admin, 201 for admin, src revoked + dst active");
    pool.close().await;
}

// ─────────────────────────────────────────────────────────────────────
// 4. OFFLINE TOKEN (Ed25519)
// ─────────────────────────────────────────────────────────────────────

#[tokio::test]
#[serial]
async fn test_offline_token_e2e() {
    let client = require_server().await;

    let signing_key_b64 = match std::env::var("SAWABONA_CATALOG__SIGNING_KEY_B64") {
        Ok(v) if !v.is_empty() => v,
        _ => {
            eprintln!("SKIP offline-token e2e — SAWABONA_CATALOG__SIGNING_KEY_B64 not set");
            return;
        }
    };

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&e2e_db_url())
        .await
        .unwrap();
    sqlx::query("TRUNCATE products, licenses, plans, devices, revoked_keys CASCADE")
        .execute(&pool)
        .await
        .unwrap();

    let (_pid, _plid, lic_id, _key) = fresh_license(&client, "offline").await;

    let resp = client
        .post(format!(
            "{BASE}/api/v1/licenses/{}/offline-token?ttl_days=7",
            lic_id
        ))
        .header("Authorization", api_key())
        .send()
        .await
        .unwrap();
    let st = resp.status();
    let body: Value = resp.json().await.unwrap();
    assert!(
        st.is_success(),
        "offline-token issuance failed: {} — {}",
        st,
        body
    );

    let envelope: OfflineTokenEnvelope = serde_json::from_value(body).unwrap();
    assert_eq!(envelope.schema_version, 1);

    // Verify the Ed25519 signature against the configured public key.
    let seed = signing_key_from_b64(&signing_key_b64).expect("seed decode");
    let pubkey_b64 = public_key_b64_from_seed(&seed);
    let pubkey_bytes = base64::engine::general_purpose::STANDARD
        .decode(pubkey_b64)
        .unwrap();
    let pk_arr: [u8; 32] = pubkey_bytes.as_slice().try_into().unwrap();
    let vk = VerifyingKey::from_bytes(&pk_arr).unwrap();

    let payload_bytes = base64::engine::general_purpose::STANDARD
        .decode(envelope.payload_b64.as_bytes())
        .unwrap();
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(envelope.signature.as_bytes())
        .unwrap();
    let sig_arr: [u8; 64] = sig_bytes.as_slice().try_into().unwrap();
    let sig = Signature::from_bytes(&sig_arr);

    vk.verify(&payload_bytes, &sig)
        .expect("Ed25519 signature must verify");

    // Inspect the inner payload — license id and tenant must match.
    let inner: Value = serde_json::from_slice(&payload_bytes).unwrap();
    assert_eq!(inner["license_id"].as_str().unwrap(), lic_id);
    assert_eq!(
        inner["token_type"].as_str().unwrap(),
        "offline_license_token_v1"
    );
    assert_eq!(inner["product_slug"].as_str().unwrap(), "admin-e2e-offline");

    println!("  ✓ Offline-token → Ed25519 signature verified, inner payload bound to license");
    pool.close().await;
}

// ─────────────────────────────────────────────────────────────────────
// 5. EXPIRED — set expires_at in the past and re-validate
// ─────────────────────────────────────────────────────────────────────

#[tokio::test]
#[serial]
async fn test_expired_license_e2e() {
    let client = require_server().await;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&e2e_db_url())
        .await
        .unwrap();
    sqlx::query("TRUNCATE products, licenses, plans, devices, revoked_keys CASCADE")
        .execute(&pool)
        .await
        .unwrap();

    let (_pid, _plid, lic_id, key) = fresh_license(&client, "expired").await;
    let fp = "2".repeat(64);

    // Backdate expires_at and flip status — no API to force expiry exists,
    // and `expires_at < now` does not auto-flip status server-side: the
    // production behavior is that validate() returns "expired" when status
    // is `Expired`, not when expires_at < now. So set both.
    sqlx::query(
        "UPDATE licenses \
         SET expires_at = NOW() - INTERVAL '1 day', status = 'expired' \
         WHERE id = $1::uuid",
    )
    .bind(&lic_id)
    .execute(&pool)
    .await
    .unwrap();

    // Challenge endpoint guards on `status == Active`, so an expired
    // license must yield a non-2xx with a status-related message.
    let resp = client
        .post(format!("{BASE}/api/v1/geometric-proof/challenge"))
        .json(&json!({
            "license_key": key, "product_slug": "admin-e2e-expired",
            "device_hash": fp
        }))
        .send()
        .await
        .unwrap();
    let st = resp.status();
    let body = resp.text().await.unwrap_or_default();
    assert!(
        !st.is_success(),
        "Expired license must not yield a challenge ({} — {})",
        st,
        body
    );
    assert!(
        body.to_lowercase().contains("expired") || body.to_lowercase().contains("not active"),
        "Error must mention expired/inactive: {}",
        body
    );

    println!("  ✓ Expired license → challenge denied with status-related error");
    pool.close().await;
}
